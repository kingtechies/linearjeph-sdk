package lof

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var sessSecret = []byte("session-secret-session-secret-32")

func TestSessionRoundTripAndTamper(t *testing.T) {
	tok, err := SignSession("user:42", sessSecret, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	v, err := VerifySession(tok, sessSecret)
	if err != nil || v != "user:42" {
		t.Fatal(v, err)
	}
	p := strings.Split(tok, ".")
	forged := strings.Join([]string{p[0], b64.EncodeToString([]byte(`{"exp":9999999999,"iat":1,"v":"user:1"}`)), p[2]}, ".")
	if _, err := VerifySession(forged, sessSecret); !errors.Is(err, ErrSessionInvalid) {
		t.Fatal(err)
	}
	if _, err := VerifySession(tok, []byte(strings.Repeat("z", 32))); err == nil {
		t.Fatal("wrong secret accepted")
	}
}

func TestSessionExpiryAndRotation(t *testing.T) {
	now := time.Now()
	tok, _ := signSessionAt("v", sessSecret, time.Minute, now)
	if _, _, _, err := verifySessionAt(tok, now.Add(2*time.Minute), sessSecret); !errors.Is(err, ErrSessionExpired) {
		t.Fatal(err)
	}
	newSecret := []byte(strings.Repeat("N", 32))
	if v, err := VerifySession(tok, newSecret, sessSecret); err != nil || v != "v" {
		t.Fatal("old secret should still verify during rotation", err)
	}
	if _, err := SignSession("v", []byte("short"), time.Minute); !errors.Is(err, ErrSecretTooShort) {
		t.Fatal(err)
	}
	if _, err := SignSession("v", sessSecret, 0); err == nil {
		t.Fatal("zero ttl accepted")
	}
	for _, bad := range []string{"", "x", "lofs1.a", "lofs1.a.b.c", strings.Repeat("a", 5000)} {
		if _, err := VerifySession(bad, sessSecret); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestBuildCookieDefaults(t *testing.T) {
	c, err := BuildCookie(CookieOptions{Name: "sid", Value: "abc", MaxAge: time.Hour})
	if err != nil || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.MaxAge != 3600 {
		t.Fatalf("%+v %v", c, err)
	}
	if s := c.String(); !strings.Contains(s, "Secure") || !strings.Contains(s, "HttpOnly") || !strings.Contains(s, "SameSite=Lax") {
		t.Fatal(s)
	}
}

func TestBuildCookieHostPrefix(t *testing.T) {
	c, err := BuildCookie(CookieOptions{Name: "sid", Value: "x", HostPrefix: true, SameSite: http.SameSiteStrictMode})
	if err != nil || c.Name != "__Host-sid" || c.Domain != "" || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("%+v %v", c, err)
	}
	for _, o := range []CookieOptions{
		{Name: "a", HostPrefix: true, Domain: "example.com"},
		{Name: "a", HostPrefix: true, Path: "/app"},
		{Name: "a", HostPrefix: true, Insecure: true},
		{Name: "a", SameSite: http.SameSiteNoneMode, Insecure: true},
		{Name: "bad name"}, {Name: ""}, {Name: "a", Value: "x;y"}, {Name: "a", Value: "x\r\nSet-Cookie: b=1"},
	} {
		if _, err := BuildCookie(o); err == nil {
			t.Fatalf("%+v accepted", o)
		}
	}
}

func TestRefreshRotation(t *testing.T) {
	st := NewMemoryRefreshStore()
	t1, err := IssueRefresh(st, "user-1", time.Hour)
	if err != nil || !strings.HasPrefix(t1.Token, "lofr1_") {
		t.Fatal(err)
	}
	t2, err := RotateRefresh(st, t1.Token, time.Hour)
	if err != nil || t2.Family != t1.Family || t2.Token == t1.Token || t2.Subject != "user-1" {
		t.Fatal(t2, err)
	}
	t3, err := RotateRefresh(st, t2.Token, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_ = t3
}

func TestRefreshReuseRevokesFamily(t *testing.T) {
	st := NewMemoryRefreshStore()
	t1, _ := IssueRefresh(st, "u", time.Hour)
	t2, _ := RotateRefresh(st, t1.Token, time.Hour)
	// The old token is replayed (stolen): the family dies, including the legitimate newest token.
	if _, err := RotateRefresh(st, t1.Token, time.Hour); !errors.Is(err, ErrRefreshReuse) {
		t.Fatal(err)
	}
	if _, err := RotateRefresh(st, t2.Token, time.Hour); !errors.Is(err, ErrRefreshRevoked) {
		t.Fatal("newest token survived the revocation:", err)
	}
	// A different family is untouched.
	other, _ := IssueRefresh(st, "u", time.Hour)
	if _, err := RotateRefresh(st, other.Token, time.Hour); err != nil {
		t.Fatal(err)
	}
}

func TestRefreshUnknownExpiredMalformed(t *testing.T) {
	st := NewMemoryRefreshStore()
	if _, err := RotateRefresh(st, "lofr1_nope", time.Hour); !errors.Is(err, ErrRefreshUnknown) {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "x", strings.Repeat("a", 500)} {
		if _, err := RotateRefresh(st, bad, time.Hour); !errors.Is(err, ErrRefreshUnknown) {
			t.Fatal(err)
		}
	}
	tok, _ := IssueRefresh(st, "u", time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	if _, err := RotateRefresh(st, tok.Token, time.Hour); !errors.Is(err, ErrRefreshExpired) {
		t.Fatal(err)
	}
	if _, err := IssueRefresh(st, "u", 0); err == nil {
		t.Fatal("zero ttl accepted")
	}
}

func TestRefreshStoresOnlyHash(t *testing.T) {
	st := NewMemoryRefreshStore()
	tok, _ := IssueRefresh(st, "u", time.Hour)
	for h := range st.recs {
		if strings.Contains(h, tok.Token) || h != refreshHash(tok.Token) {
			t.Fatal("raw token stored")
		}
	}
}

func TestRefreshConcurrentRotationOnlyOneWins(t *testing.T) {
	st := NewMemoryRefreshStore()
	tok, _ := IssueRefresh(st, "u", time.Hour)
	var ok, reuse int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := RotateRefresh(st, tok.Token, time.Hour)
			switch {
			case err == nil:
				atomic.AddInt32(&ok, 1)
			case errors.Is(err, ErrRefreshReuse):
				atomic.AddInt32(&reuse, 1)
			}
		}()
	}
	wg.Wait()
	if ok != 1 || reuse != 15 {
		t.Fatal(ok, reuse)
	}
}

func TestCSRFBoundToSession(t *testing.T) {
	tok, err := IssueCSRF("sess-1", sessSecret)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCSRF(tok, "sess-1", sessSecret); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCSRF(tok, "sess-2", sessSecret); !errors.Is(err, ErrCSRF) {
		t.Fatal("token valid for another session")
	}
	if err := VerifyCSRF(tok, "sess-1", []byte(strings.Repeat("q", 32))); err == nil {
		t.Fatal("wrong secret")
	}
	for _, bad := range []string{"", ".", "abc", "a.b", strings.Repeat("x", 300)} {
		if VerifyCSRF(bad, "sess-1", sessSecret) == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	other, _ := IssueCSRF("sess-1", sessSecret)
	if other == tok {
		t.Fatal("tokens must be random")
	}
}

func TestCSRFDoubleSubmitPair(t *testing.T) {
	tok, _ := IssueCSRF("s", sessSecret)
	if err := VerifyCSRFPair(tok, tok, "s", sessSecret); err != nil {
		t.Fatal(err)
	}
	other, _ := IssueCSRF("s", sessSecret)
	if VerifyCSRFPair(tok, other, "s", sessSecret) == nil {
		t.Fatal("different cookie and header accepted")
	}
	if VerifyCSRFPair("", "", "s", sessSecret) == nil {
		t.Fatal("empty pair accepted")
	}
}

func TestNonceReplay(t *testing.T) {
	st := NewMemoryNonceStore(10)
	if err := CheckNonce(st, "n1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := CheckNonce(st, "n1", time.Minute); !errors.Is(err, ErrReplay) {
		t.Fatal(err)
	}
	if err := CheckNonce(st, "", time.Minute); err == nil {
		t.Fatal("empty nonce")
	}
	if err := CheckNonce(st, strings.Repeat("a", 300), time.Minute); err == nil {
		t.Fatal("huge nonce")
	}
}

func TestNonceExpiryAndFailClosedWhenFull(t *testing.T) {
	st := NewMemoryNonceStore(2)
	now := time.Now()
	st.now = func() time.Time { return now }
	_ = CheckNonce(st, "a", time.Minute)
	_ = CheckNonce(st, "b", time.Second)
	if err := CheckNonce(st, "c", time.Minute); !errors.Is(err, ErrNonceStoreFull) {
		t.Fatal("full store must refuse, not evict live nonces:", err)
	}
	now = now.Add(2 * time.Second) // b expired
	if err := CheckNonce(st, "c", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := CheckNonce(st, "a", time.Minute); !errors.Is(err, ErrReplay) {
		t.Fatal("a must still be remembered")
	}
}

func TestRequestSigning(t *testing.T) {
	body := []byte(`{"amount_kobo":5000}`)
	h, err := SignRequest(sessSecret, "post", "/v1/pay?x=1", body, 1_800_000_000)
	if err != nil {
		t.Fatal(err)
	}
	n, err := VerifyRequest([][]byte{sessSecret}, "POST", "/v1/pay?x=1", body, h, 1_800_000_100, 300)
	if err != nil || n != "req:"+h[strings.Index(h, "v1=")+3:] {
		t.Fatal(n, err)
	}
	cases := []struct {
		name, method, path string
		body               []byte
		now                int64
	}{
		{"method", "GET", "/v1/pay?x=1", body, 1_800_000_100},
		{"path", "POST", "/v1/pay?x=2", body, 1_800_000_100},
		{"body", "POST", "/v1/pay?x=1", []byte(`{"amount_kobo":9000}`), 1_800_000_100},
		{"stale", "POST", "/v1/pay?x=1", body, 1_800_001_000},
		{"early", "POST", "/v1/pay?x=1", body, 1_799_999_000},
	}
	for _, c := range cases {
		if _, err := VerifyRequest([][]byte{sessSecret}, c.method, c.path, c.body, h, c.now, 300); err == nil {
			t.Fatalf("%s accepted", c.name)
		}
	}
	if _, err := VerifyRequest([][]byte{[]byte(strings.Repeat("k", 32))}, "POST", "/v1/pay?x=1", body, h, 1_800_000_100, 300); err == nil {
		t.Fatal("wrong key accepted")
	}
}

func TestRequestSigningHeaderParsing(t *testing.T) {
	h, _ := SignRequest(sessSecret, "GET", "/a", nil, 1_800_000_000)
	if _, err := SignRequest([]byte("short"), "GET", "/a", nil, 1); !errors.Is(err, ErrSecretTooShort) {
		t.Fatal(err)
	}
	if _, err := VerifyRequest([][]byte{sessSecret}, "GET", "/a", nil, h, 1_800_000_000, 0); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "t=1", "v1=zz", "t=x,v1=00"} {
		if _, err := VerifyRequest([][]byte{sessSecret}, "GET", "/a", nil, bad, 1, 300); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestRandomTokenBounds(t *testing.T) {
	if len(RandomToken(1)) < 21 || len(RandomToken(1000)) > 180 || RandomToken(32) == RandomToken(32) {
		t.Fatal("bounds")
	}
}
