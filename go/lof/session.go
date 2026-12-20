package lof

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

var b64 = base64.RawURLEncoding

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("lof: system random source failed")
	}
	return b64.EncodeToString(b)
}

// RandomToken returns n random bytes (16 to 128) as unpadded base64url. It panics only if the system random source
// fails, which is not recoverable.
func RandomToken(n int) string {
	if n < 16 {
		n = 16
	}
	if n > 128 {
		n = 128
	}
	return randToken(n)
}

func mac(secret []byte, parts ...string) []byte {
	m := hmac.New(sha256.New, secret)
	for i, p := range parts {
		if i > 0 {
			m.Write([]byte{0})
		}
		m.Write([]byte(p))
	}
	return m.Sum(nil)
}

// ---- signed sessions -------------------------------------------------------------------------------------------

// Errors for signed sessions, CSRF and replay checks.
var (
	ErrSessionInvalid = errors.New("lof: invalid session token")
	ErrSessionExpired = errors.New("lof: session expired")
	ErrSecretTooShort = errors.New("lof: secret must be at least 32 bytes")
	ErrCSRF           = errors.New("lof: invalid CSRF token")
	ErrReplay         = errors.New("lof: nonce already used")
)

const maxSessionValue = 2048

// SignSession returns a tamper-evident token "lofs1.<b64url(canonical {exp,iat,v})>.<b64url(HMAC(secret, "lofs1." +
// payload))>" that expires after ttl (the format shared by every LOF SDK, docs/lof/vectors-v2.json). The value is not
// encrypted: do not put secrets in it. secret needs at least 32 bytes.
func SignSession(value string, secret []byte, ttl time.Duration) (string, error) {
	return signSessionAt(value, secret, ttl, time.Now())
}

func signSessionAt(value string, secret []byte, ttl time.Duration, now time.Time) (string, error) {
	if len(secret) < 32 {
		return "", ErrSecretTooShort
	}
	if ttl <= 0 || len(value) > maxSessionValue {
		return "", errors.New("lof: bad session ttl or value")
	}
	iat := now.Unix()
	payload, err := Canonical(map[string]any{"exp": iat + int64(ttl/time.Second), "iat": iat, "v": value})
	if err != nil {
		return "", err
	}
	body := b64.EncodeToString(payload)
	return "lofs1." + body + "." + b64.EncodeToString(macRaw(secret, "lofs1."+body)), nil
}

func macRaw(secret []byte, data string) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// VerifySession checks a SignSession token against any of the secrets (the first signs, the rest let you rotate) and
// returns the value. The comparison is constant time.
func VerifySession(token string, secrets ...[]byte) (string, error) {
	v, _, _, err := verifySessionAt(token, time.Now(), secrets...)
	return v, err
}

// VerifySessionClaims is VerifySession that also returns the issued-at and expiry (unix seconds).
func VerifySessionClaims(token string, secrets ...[]byte) (value string, iat, exp int64, err error) {
	return verifySessionAt(token, time.Now(), secrets...)
}

func verifySessionAt(token string, now time.Time, secrets ...[]byte) (string, int64, int64, error) {
	if len(token) > maxSessionValue*2 {
		return "", 0, 0, ErrSessionInvalid
	}
	p := strings.Split(token, ".")
	if len(p) != 3 || p[0] != "lofs1" {
		return "", 0, 0, ErrSessionInvalid
	}
	got, err := b64.DecodeString(p[2])
	if err != nil || len(got) != sha256.Size {
		return "", 0, 0, ErrSessionInvalid
	}
	ok := false
	for _, s := range secrets {
		if len(s) >= 32 && hmac.Equal(got, macRaw(s, "lofs1."+p[1])) {
			ok = true
		}
	}
	if !ok {
		return "", 0, 0, ErrSessionInvalid
	}
	raw, err := b64.DecodeString(p[1])
	if err != nil {
		return "", 0, 0, ErrSessionInvalid
	}
	var c struct {
		V   *string `json:"v"`
		Iat *int64  `json:"iat"`
		Exp *int64  `json:"exp"`
	}
	if err := json.Unmarshal(raw, &c); err != nil || c.V == nil || c.Iat == nil || c.Exp == nil {
		return "", 0, 0, ErrSessionInvalid
	}
	if now.Unix() >= *c.Exp {
		return "", 0, 0, ErrSessionExpired
	}
	if *c.Iat > now.Unix()+60 {
		return "", 0, 0, ErrSessionInvalid
	}
	return *c.V, *c.Iat, *c.Exp, nil
}

// ---- cookies ---------------------------------------------------------------------------------------------------

// CookieOptions builds a hardened Set-Cookie. The zero value is Secure, HttpOnly, SameSite=Lax, Path=/.
type CookieOptions struct {
	Name       string
	Value      string
	Path       string        // default "/"
	Domain     string        // not allowed with HostPrefix
	MaxAge     time.Duration // 0 = session cookie
	Insecure   bool          // allow plain HTTP (local development only); not allowed with HostPrefix
	ReadByJS   bool          // clear HttpOnly (rarely right)
	SameSite   http.SameSite // default Lax; use http.SameSiteStrictMode for the strictest
	HostPrefix bool          // name becomes __Host-<Name>: Secure, Path=/, no Domain
}

// BuildCookie returns the cookie. It refuses combinations a browser would silently drop or that weaken it:
// __Host- with a Domain or a non-root Path or Insecure, SameSite=None without Secure, and an invalid name or value.
func BuildCookie(o CookieOptions) (*http.Cookie, error) {
	name := o.Name
	if name == "" || strings.ContainsAny(name, " \t;,=()<>@:\\\"/[]?{}\r\n") {
		return nil, errors.New("lof: bad cookie name")
	}
	if strings.ContainsAny(o.Value, ";\r\n,\" \\") {
		return nil, errors.New("lof: bad cookie value")
	}
	path := o.Path
	if path == "" {
		path = "/"
	}
	if o.HostPrefix {
		if o.Domain != "" || path != "/" || o.Insecure {
			return nil, errors.New("lof: __Host- cookies need Secure, Path=/ and no Domain")
		}
		name = "__Host-" + strings.TrimPrefix(name, "__Host-")
	}
	ss := o.SameSite
	if ss == 0 {
		ss = http.SameSiteLaxMode
	}
	if ss == http.SameSiteNoneMode && o.Insecure {
		return nil, errors.New("lof: SameSite=None needs Secure")
	}
	c := &http.Cookie{Name: name, Value: o.Value, Path: path, Domain: o.Domain, Secure: !o.Insecure,
		HttpOnly: !o.ReadByJS, SameSite: ss}
	if o.MaxAge > 0 {
		c.MaxAge = int(o.MaxAge.Seconds())
		c.Expires = time.Now().Add(o.MaxAge).UTC()
	}
	return c, nil
}

// ---- refresh token rotation with reuse detection -------------------------------------------------------------------

// Refresh errors.
var (
	ErrRefreshUnknown = errors.New("lof: unknown refresh token")
	ErrRefreshExpired = errors.New("lof: refresh token expired")
	ErrRefreshReuse   = errors.New("lof: refresh token reuse detected, family revoked")
	ErrRefreshRevoked = errors.New("lof: refresh token family revoked")
)

// RefreshRecord is what a store keeps per refresh token. Only the SHA-256 of the token is stored.
type RefreshRecord struct {
	Hash      string
	Family    string
	Subject   string
	ExpiresAt time.Time
	Used      bool
}

// RefreshStore is the pluggable storage. Take must be atomic: it returns the record and marks it used in one step,
// reporting whether it already was, so two concurrent rotations of one token cannot both succeed.
type RefreshStore interface {
	Save(rec RefreshRecord) error
	Take(hash string) (rec RefreshRecord, found, wasUsed bool, err error)
	RevokeFamily(family string) error
	FamilyRevoked(family string) (bool, error)
}

// RefreshToken is the result of issuing or rotating.
type RefreshToken struct {
	Token     string
	Family    string
	Subject   string
	ExpiresAt time.Time
}

func refreshHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// IssueRefresh starts a new family for subject and returns the first token.
func IssueRefresh(store RefreshStore, subject string, ttl time.Duration) (RefreshToken, error) {
	return issueRefresh(store, randToken(16), subject, ttl)
}

func issueRefresh(store RefreshStore, family, subject string, ttl time.Duration) (RefreshToken, error) {
	if ttl <= 0 {
		return RefreshToken{}, errors.New("lof: refresh ttl must be positive")
	}
	tok := "lofr1_" + randToken(32)
	exp := time.Now().Add(ttl)
	if err := store.Save(RefreshRecord{Hash: refreshHash(tok), Family: family, Subject: subject, ExpiresAt: exp}); err != nil {
		return RefreshToken{}, err
	}
	return RefreshToken{Token: tok, Family: family, Subject: subject, ExpiresAt: exp}, nil
}

// RotateRefresh exchanges a refresh token for a new one in the same family. Presenting a token that was already
// rotated is theft or a replay: the whole family is revoked and ErrRefreshReuse comes back, so both the thief and the
// victim must sign in again.
func RotateRefresh(store RefreshStore, token string, ttl time.Duration) (RefreshToken, error) {
	if !strings.HasPrefix(token, "lofr1_") || len(token) > 200 {
		return RefreshToken{}, ErrRefreshUnknown
	}
	rec, found, was, err := store.Take(refreshHash(token))
	if err != nil {
		return RefreshToken{}, err
	}
	if !found {
		return RefreshToken{}, ErrRefreshUnknown
	}
	if was {
		_ = store.RevokeFamily(rec.Family)
		return RefreshToken{}, ErrRefreshReuse
	}
	if rev, err := store.FamilyRevoked(rec.Family); err != nil {
		return RefreshToken{}, err
	} else if rev {
		return RefreshToken{}, ErrRefreshRevoked
	}
	if time.Now().After(rec.ExpiresAt) {
		return RefreshToken{}, ErrRefreshExpired
	}
	return issueRefresh(store, rec.Family, rec.Subject, ttl)
}

// MemoryRefreshStore is an in-memory RefreshStore for tests and single-process apps.
type MemoryRefreshStore struct {
	mu      sync.Mutex
	recs    map[string]RefreshRecord
	revoked map[string]bool
}

// NewMemoryRefreshStore returns an empty store.
func NewMemoryRefreshStore() *MemoryRefreshStore {
	return &MemoryRefreshStore{recs: map[string]RefreshRecord{}, revoked: map[string]bool{}}
}

// Save implements RefreshStore.
func (s *MemoryRefreshStore) Save(r RefreshRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs[r.Hash] = r
	return nil
}

// Take implements RefreshStore.
func (s *MemoryRefreshStore) Take(h string) (RefreshRecord, bool, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.recs[h]
	if !ok {
		return RefreshRecord{}, false, false, nil
	}
	was := r.Used
	r.Used = true
	s.recs[h] = r
	return r, true, was, nil
}

// RevokeFamily implements RefreshStore.
func (s *MemoryRefreshStore) RevokeFamily(f string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked[f] = true
	return nil
}

// FamilyRevoked implements RefreshStore.
func (s *MemoryRefreshStore) FamilyRevoked(f string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revoked[f], nil
}

// ---- CSRF ------------------------------------------------------------------------------------------------------

// IssueCSRF returns a token bound to the session id: "<nonce>.<hmac(secret, session_id, nonce)>". Send it in a
// cookie (double submit) and require it back in a header such as X-CSRF-Token.
func IssueCSRF(sessionID string, secret []byte) (string, error) {
	if len(secret) < 32 {
		return "", ErrSecretTooShort
	}
	n := randToken(18)
	return csrfTokenFor(secret, sessionID, n), nil
}

// VerifyCSRF checks a token from IssueCSRF for this session id in constant time.
func VerifyCSRF(token, sessionID string, secrets ...[]byte) error {
	i := strings.IndexByte(token, '.')
	if i <= 0 || len(token) > 200 {
		return ErrCSRF
	}
	got, err := b64.DecodeString(token[i+1:])
	if err != nil {
		return ErrCSRF
	}
	ok := false
	for _, s := range secrets {
		if len(s) >= 32 && hmac.Equal(got, macRaw(s, "lofcsrf1|"+sessionID+"|"+token[:i])) {
			ok = true
		}
	}
	if !ok {
		return ErrCSRF
	}
	return nil
}

// VerifyCSRFPair is the double-submit check: the cookie value and the header value must be equal (constant time) and
// the token must verify for the session.
func VerifyCSRFPair(cookieValue, headerValue, sessionID string, secrets ...[]byte) error {
	if cookieValue == "" || subtle.ConstantTimeCompare([]byte(cookieValue), []byte(headerValue)) != 1 {
		return ErrCSRF
	}
	return VerifyCSRF(headerValue, sessionID, secrets...)
}

// ---- nonce replay protection ---------------------------------------------------------------------------------------

// NonceStore remembers nonces. Add must be atomic and return false when the nonce is already present and unexpired.
type NonceStore interface {
	Add(nonce string, ttl time.Duration) (bool, error)
}

// CheckNonce records nonce for ttl and returns ErrReplay when it was seen before.
func CheckNonce(store NonceStore, nonce string, ttl time.Duration) error {
	if nonce == "" || len(nonce) > 256 || ttl <= 0 {
		return errors.New("lof: bad nonce or ttl")
	}
	fresh, err := store.Add(nonce, ttl)
	if err != nil {
		return err
	}
	if !fresh {
		return ErrReplay
	}
	return nil
}

// MemoryNonceStore is a bounded in-memory NonceStore. When full it first drops expired entries; if still full it
// refuses new nonces (fail closed), so an attacker cannot flush the store to enable a replay.
type MemoryNonceStore struct {
	mu  sync.Mutex
	m   map[string]time.Time
	max int
	now func() time.Time
}

// ErrNonceStoreFull is returned when a MemoryNonceStore is at capacity with live entries.
var ErrNonceStoreFull = errors.New("lof: nonce store full")

// NewMemoryNonceStore returns a store holding at most max live nonces (default 100000).
func NewMemoryNonceStore(max int) *MemoryNonceStore {
	if max <= 0 {
		max = 100000
	}
	return &MemoryNonceStore{m: map[string]time.Time{}, max: max, now: time.Now}
}

// Add implements NonceStore.
func (s *MemoryNonceStore) Add(nonce string, ttl time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if exp, ok := s.m[nonce]; ok && now.Before(exp) {
		return false, nil
	}
	if len(s.m) >= s.max {
		for k, exp := range s.m {
			if !now.Before(exp) {
				delete(s.m, k)
			}
		}
		if len(s.m) >= s.max {
			return false, ErrNonceStoreFull
		}
	}
	s.m[nonce] = now.Add(ttl)
	return true, nil
}

// ---- request signing -------------------------------------------------------------------------------------------

// RequestSignatureHeader is the header SignRequest values travel in.
const RequestSignatureHeader = "LOF-Request-Signature"

// SignRequest signs a service-to-service call (the format shared by every LOF SDK): the header value is
// "t=<ts>,v1=<hex HMAC-SHA256(secret, "lofreq1\n" METHOD "\n" path-with-query "\n" ts "\n" hex(sha256(body)))>".
func SignRequest(secret []byte, method, pathWithQuery string, body []byte, ts int64) (string, error) {
	if len(secret) < 32 {
		return "", ErrSecretTooShort
	}
	return "t=" + strconv.FormatInt(ts, 10) + ",v1=" + hex.EncodeToString(requestMAC(secret, method, pathWithQuery, body, ts)), nil
}

func requestMAC(secret []byte, method, path string, body []byte, ts int64) []byte {
	bh := sha256.Sum256(body)
	return macRaw(secret, "lofreq1\n"+strings.ToUpper(method)+"\n"+path+"\n"+strconv.FormatInt(ts, 10)+"\n"+hex.EncodeToString(bh[:]))
}

// VerifyRequest checks a SignRequest header within toleranceS seconds (default 300) of now. It returns a replay key
// ("req:<signature hex>") to pass to CheckNonce when the call must be single use.
func VerifyRequest(secrets [][]byte, method, pathWithQuery string, body []byte, header string, now, toleranceS int64) (replayKey string, err error) {
	if toleranceS <= 0 {
		toleranceS = 300
	}
	var ts int64
	var sig []byte
	haveT := false
	for _, part := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch k {
		case "t":
			x, e := strconv.ParseInt(v, 10, 64)
			if e != nil {
				return "", ErrSessionInvalid
			}
			ts, haveT = x, true
		case "v1":
			b, e := hex.DecodeString(v)
			if e != nil || len(b) != sha256.Size {
				return "", ErrSessionInvalid
			}
			sig = b
		}
	}
	if !haveT || sig == nil {
		return "", ErrSessionInvalid
	}
	d := now - ts
	if d < 0 {
		d = -d
	}
	if d > toleranceS {
		return "", ErrSessionExpired
	}
	ok := false
	for _, s := range secrets {
		if len(s) >= 32 && hmac.Equal(sig, requestMAC(s, method, pathWithQuery, body, ts)) {
			ok = true
		}
	}
	if !ok {
		return "", ErrSessionInvalid
	}
	return "req:" + hex.EncodeToString(sig), nil
}

func csrfTokenFor(secret []byte, sessionID, nonce string) string {
	return nonce + "." + b64.EncodeToString(macRaw(secret, "lofcsrf1|"+sessionID+"|"+nonce))
}
