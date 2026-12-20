package lof

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"strings"
	"time"
)

// JWT algorithms this package verifies and signs. "none" is never one of them.
const (
	HS256 = "HS256"
	RS256 = "RS256"
	ES256 = "ES256"
	EdDSA = "EdDSA"
)

// Errors returned by VerifyJWT. They never include token content.
var (
	ErrJWTMalformed = errors.New("lof: malformed token")
	ErrJWTTooLarge  = errors.New("lof: token too large")
	ErrJWTAlg       = errors.New("lof: algorithm not allowed")
	ErrJWTCrit      = errors.New("lof: crit header is not supported")
	ErrJWTKey       = errors.New("lof: no usable key")
	ErrJWTSignature = errors.New("lof: invalid signature")
	ErrJWTClaims    = errors.New("lof: invalid claims")
	ErrJWTExpired   = errors.New("lof: token expired")

	// ErrJWTUnknownKID and ErrJWTKeyMismatch refine ErrJWTKey (errors.Is(err, ErrJWTKey) stays true): the token names a
	// kid no key has, or the keys given do not fit the token's algorithm (for example an RSA public key offered for
	// HS256, the alg-confusion attack).
	ErrJWTUnknownKID  error = jwtSub{"lof: unknown kid", ErrJWTKey}
	ErrJWTKeyMismatch error = jwtSub{"lof: key does not fit the algorithm", ErrJWTKey}
	// ErrJWTMaxAge refines ErrJWTExpired: the token is older than MaxAge.
	ErrJWTMaxAge error = jwtSub{"lof: token older than max age", ErrJWTExpired}
)

type jwtSub struct {
	msg    string
	parent error
}

func (e jwtSub) Error() string { return e.msg }
func (e jwtSub) Unwrap() error { return e.parent }
func (e jwtSub) Is(t error) bool {
	x, ok := t.(jwtSub)
	return ok && x.msg == e.msg
}

// DefaultMaxTokenBytes is the largest token VerifyJWT accepts unless JWTOptions.MaxTokenBytes says otherwise.
const DefaultMaxTokenBytes = 8192

// JWTKey is one verification or signing key. Exactly one of Secret (HS256), Public or Private must be set; the key
// type decides which algorithms it can serve, so an RSA public key can never be used as an HMAC secret (the classic
// alg-confusion attack). KID is matched against the token's "kid" header for key rotation. Alg optionally pins the key
// to one algorithm.
type JWTKey struct {
	KID     string
	Alg     string
	Secret  []byte           // HS256, at least 32 bytes
	Public  crypto.PublicKey // *rsa.PublicKey (>= 2048 bits), *ecdsa.PublicKey (P-256), ed25519.PublicKey
	Private crypto.Signer    // *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey; only needed to sign
}

// JWTOptions configures VerifyJWT.
type JWTOptions struct {
	Algorithms    []string      // required allowlist, for example {"RS256"}; "none" is refused at any case
	Issuer        string        // when set, "iss" must equal it
	Audience      string        // when set, "aud" (string or list) must contain it
	MaxAge        time.Duration // when set, "iat" is required and must be no older than this
	Leeway        time.Duration // clock skew, capped at 60 seconds
	MaxTokenBytes int           // default DefaultMaxTokenBytes
	AllowNoExp    bool          // by default "exp" is required
	Now           func() time.Time
}

// JWTHeader is the decoded protected header.
type JWTHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid,omitempty"`
	Typ string `json:"typ,omitempty"`
}

// VerifyJWT checks a compact JWS: size limit, strict base64url, the algorithm allowlist (never "none"), no "crit"
// header, key selection by "kid" with key-type/algorithm agreement, signature, and the registered claims (exp, nbf,
// iat, iss, aud, max age). It returns the claims. Headers that point to keys (jku, jwk, x5u) are ignored, never fetched.
func VerifyJWT(token string, keys []JWTKey, opts JWTOptions) (map[string]any, error) {
	c, _, err := VerifyJWTHeader(token, keys, opts)
	return c, err
}

// VerifyJWTHeader is VerifyJWT that also returns the header.
func VerifyJWTHeader(token string, keys []JWTKey, opts JWTOptions) (map[string]any, JWTHeader, error) {
	var hdr JWTHeader
	if len(opts.Algorithms) == 0 {
		return nil, hdr, errors.New("lof: JWTOptions.Algorithms is required")
	}
	allowed := map[string]bool{}
	for _, a := range opts.Algorithms {
		switch a {
		case HS256, RS256, ES256, EdDSA:
			allowed[a] = true
		default:
			return nil, hdr, errors.New("lof: unsupported algorithm in allowlist: " + safeAlg(a))
		}
	}
	max := opts.MaxTokenBytes
	if max <= 0 {
		max = DefaultMaxTokenBytes
	}
	if len(token) > max {
		return nil, hdr, ErrJWTTooLarge
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return nil, hdr, ErrJWTMalformed
	}
	hb, err := b64dec(parts[0])
	if err != nil {
		return nil, hdr, ErrJWTMalformed
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(hb, &raw); err != nil {
		return nil, hdr, ErrJWTMalformed
	}
	if _, has := raw["crit"]; has {
		return nil, hdr, ErrJWTCrit
	}
	var alg, kid string
	if json.Unmarshal(raw["alg"], &alg) != nil || alg == "" {
		return nil, hdr, ErrJWTMalformed
	}
	if raw["kid"] != nil && json.Unmarshal(raw["kid"], &kid) != nil {
		return nil, hdr, ErrJWTMalformed
	}
	if strings.EqualFold(alg, "none") || !allowed[alg] {
		return nil, hdr, ErrJWTAlg
	}
	hdr.Alg, hdr.Kid = alg, kid
	_ = json.Unmarshal(raw["typ"], &hdr.Typ)
	sig, err := b64dec(parts[2])
	if err != nil || len(sig) == 0 {
		return nil, hdr, ErrJWTMalformed
	}
	signed := []byte(parts[0] + "." + parts[1])

	cands := candidateKeys(keys, alg, kid)
	if len(cands) == 0 {
		labeled, named := len(keys) > 0, false
		for _, k := range keys {
			if k.KID == "" {
				labeled = false
			} else if k.KID == kid {
				named = true
			}
		}
		if (kid != "" && !named && !unlabeledKey(keys)) || (kid == "" && labeled) {
			return nil, hdr, ErrJWTUnknownKID
		}
		return nil, hdr, ErrJWTKeyMismatch
	}
	ok := false
	for _, k := range cands {
		if verifySig(alg, k, signed, sig) {
			ok = true
			break
		}
	}
	if !ok {
		return nil, hdr, ErrJWTSignature
	}
	pb, err := b64dec(parts[1])
	if err != nil {
		return nil, hdr, ErrJWTMalformed
	}
	dec := json.NewDecoder(bytes.NewReader(pb))
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil || claims == nil {
		return nil, hdr, ErrJWTMalformed
	}
	if err := checkClaims(claims, opts); err != nil {
		return nil, hdr, err
	}
	return claims, hdr, nil
}

func safeAlg(a string) string {
	if len(a) > 16 {
		a = a[:16]
	}
	return a
}

func b64dec(s string) ([]byte, error) {
	if strings.ContainsAny(s, "=+/ \r\n") {
		return nil, ErrJWTMalformed
	}
	return base64.RawURLEncoding.DecodeString(s)
}

// candidateKeys picks the keys a token may be checked against: same kid when the token names one, and only keys whose
// type belongs to the algorithm.
func candidateKeys(keys []JWTKey, alg, kid string) []JWTKey {
	var out []JWTKey
	for _, k := range keys {
		if kid != "" && k.KID != "" && k.KID != kid {
			continue
		}
		if kid == "" && k.KID != "" && len(keys) > 1 {
			// An unlabeled token may still match a labeled key when it is the only choice; with several keys the
			// token must say which one it means.
			continue
		}
		if k.Alg != "" && k.Alg != alg {
			continue
		}
		if keyFits(alg, k) {
			out = append(out, k)
		}
	}
	return out
}

func unlabeledKey(keys []JWTKey) bool {
	for _, k := range keys {
		if k.KID == "" {
			return true
		}
	}
	return false
}

func keyFits(alg string, k JWTKey) bool {
	pub := k.Public
	if pub == nil && k.Private != nil {
		pub = k.Private.Public()
	}
	n := 0
	if len(k.Secret) > 0 {
		n++
	}
	if pub != nil {
		n++
	}
	if n != 1 { // a key that is both an HMAC secret and a public key is ambiguous
		return false
	}
	switch alg {
	case HS256:
		return len(k.Secret) >= 32
	case RS256:
		p, ok := pub.(*rsa.PublicKey)
		return ok && p.N != nil && p.N.BitLen() >= 2048 && p.E >= 65537
	case ES256:
		p, ok := pub.(*ecdsa.PublicKey)
		return ok && p.Curve == elliptic.P256()
	case EdDSA:
		p, ok := pub.(ed25519.PublicKey)
		return ok && len(p) == ed25519.PublicKeySize
	}
	return false
}

func verifySig(alg string, k JWTKey, signed, sig []byte) bool {
	pub := k.Public
	if pub == nil && k.Private != nil {
		pub = k.Private.Public()
	}
	switch alg {
	case HS256:
		m := hmac.New(sha256.New, k.Secret)
		m.Write(signed)
		return hmac.Equal(m.Sum(nil), sig)
	case RS256:
		h := sha256.Sum256(signed)
		return rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA256, h[:], sig) == nil
	case ES256:
		if len(sig) != 64 {
			return false
		}
		h := sha256.Sum256(signed)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(pub.(*ecdsa.PublicKey), h[:], r, s)
	case EdDSA:
		return ed25519.Verify(pub.(ed25519.PublicKey), signed, sig)
	}
	return false
}

func numDate(v any) (float64, bool) {
	f, ok := v.(float64)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func checkClaims(c map[string]any, o JWTOptions) error {
	now := time.Now()
	if o.Now != nil {
		now = o.Now()
	}
	leeway := o.Leeway
	if leeway < 0 {
		leeway = 0
	}
	if leeway > 60*time.Second {
		leeway = 60 * time.Second
	}
	t := float64(now.UnixNano()) / 1e9
	lw := leeway.Seconds()
	if v, has := c["exp"]; has {
		e, ok := numDate(v)
		if !ok {
			return ErrJWTClaims
		}
		if t-lw >= e {
			return ErrJWTExpired
		}
	} else if !o.AllowNoExp {
		return ErrJWTClaims
	}
	if v, has := c["nbf"]; has {
		n, ok := numDate(v)
		if !ok {
			return ErrJWTClaims
		}
		if t+lw < n {
			return ErrJWTClaims
		}
	}
	if v, has := c["iat"]; has {
		i, ok := numDate(v)
		if !ok {
			return ErrJWTClaims
		}
		if i > t+lw {
			return ErrJWTClaims
		}
		if o.MaxAge > 0 && t-i > o.MaxAge.Seconds()+lw {
			return ErrJWTMaxAge
		}
	} else if o.MaxAge > 0 {
		return ErrJWTClaims
	}
	if o.Issuer != "" {
		if s, _ := c["iss"].(string); s != o.Issuer {
			return ErrJWTClaims
		}
	}
	if o.Audience != "" {
		found := false
		switch a := c["aud"].(type) {
		case string:
			found = a == o.Audience
		case []any:
			for _, x := range a {
				if s, _ := x.(string); s == o.Audience {
					found = true
				}
			}
		}
		if !found {
			return ErrJWTClaims
		}
	}
	return nil
}

// SignJWT signs claims with key using alg (HS256, RS256, ES256 or EdDSA). The key must fit the algorithm. kid is put in
// the header when key.KID is set. Claims are not modified: add exp, iat and so on yourself (see JWTClaims).
func SignJWT(claims map[string]any, key JWTKey, alg string) (string, error) {
	if key.Alg != "" && key.Alg != alg {
		return "", errors.New("lof: key is pinned to another algorithm")
	}
	h := map[string]any{"alg": alg, "typ": "JWT"}
	if key.KID != "" {
		h["kid"] = key.KID
	}
	hj, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	cj, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signing := base64.RawURLEncoding.EncodeToString(hj) + "." + base64.RawURLEncoding.EncodeToString(cj)
	var sig []byte
	switch alg {
	case HS256:
		if len(key.Secret) < 32 || key.Private != nil || key.Public != nil {
			return "", errors.New("lof: HS256 needs a Secret of at least 32 bytes")
		}
		m := hmac.New(sha256.New, key.Secret)
		m.Write([]byte(signing))
		sig = m.Sum(nil)
	case RS256:
		k, ok := key.Private.(*rsa.PrivateKey)
		if !ok || k.N.BitLen() < 2048 {
			return "", errors.New("lof: RS256 needs an RSA private key of at least 2048 bits")
		}
		d := sha256.Sum256([]byte(signing))
		sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d[:])
		if err != nil {
			return "", err
		}
	case ES256:
		k, ok := key.Private.(*ecdsa.PrivateKey)
		if !ok || k.Curve != elliptic.P256() {
			return "", errors.New("lof: ES256 needs a P-256 private key")
		}
		d := sha256.Sum256([]byte(signing))
		r, s, err := ecdsa.Sign(rand.Reader, k, d[:])
		if err != nil {
			return "", err
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case EdDSA:
		k, ok := key.Private.(ed25519.PrivateKey)
		if !ok {
			return "", errors.New("lof: EdDSA needs an ed25519 private key")
		}
		sig = ed25519.Sign(k, []byte(signing))
	default:
		return "", errors.New("lof: unsupported algorithm")
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// JWTClaims returns a claims map with iss (when not empty), sub, aud (when not empty), iat, nbf and exp = now + ttl,
// plus a random jti, ready to pass to SignJWT. extra entries are added first and never override the registered ones.
func JWTClaims(issuer, subject, audience string, ttl time.Duration, extra map[string]any) map[string]any {
	now := time.Now().Unix()
	c := map[string]any{}
	for k, v := range extra {
		c[k] = v
	}
	if issuer != "" {
		c["iss"] = issuer
	}
	if audience != "" {
		c["aud"] = audience
	}
	c["sub"] = subject
	c["iat"], c["nbf"], c["exp"] = now, now, now+int64(ttl.Seconds())
	c["jti"] = randToken(16)
	return c
}
