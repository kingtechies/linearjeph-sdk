package guard

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kingtechies/linearjeph-sdk/go/lof"
)

func key() string { return "lofbk_" + strings.Repeat("A", 43) }

func signedBundle(t *testing.T, doc map[string]any) []byte {
	t.Helper()
	sig, err := lof.SignBundle(doc, key())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{"signature": sig}
	for k, v := range doc {
		out[k] = v
	}
	raw, _ := json.Marshal(out)
	return raw
}

func bundleClient(t *testing.T, doc map[string]any) *lof.BundleClient {
	raw := signedBundle(t, doc)
	return &lof.BundleClient{Key: key(), Fetch: func(context.Context, string) ([]byte, string, bool, error) { return raw, "", false, nil }}
}

func route(id, pattern string, rules map[string]any) map[string]any {
	return map[string]any{"id": id, "pattern": pattern, "rules": rules}
}

func doc(routes ...any) map[string]any {
	if routes == nil {
		routes = []any{}
	}
	return map[string]any{"version": 1, "issued_at": "2026-12-20T00:00:00Z", "routes": routes}
}

func newGuard(t *testing.T, cfg Config) *Guard {
	t.Helper()
	cfg.DisableEvents = cfg.SendEvents == nil
	if cfg.Logger == nil {
		cfg.Logger = slogDiscard()
	}
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close(context.Background()) })
	return g
}

var okHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	w.WriteHeader(204)
})

func do(g *Guard, method, target, body string, mod func(r *http.Request)) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, target, rd)
	r.RemoteAddr = "203.0.113.5:4000"
	if mod != nil {
		mod(r)
	}
	w := httptest.NewRecorder()
	g.Middleware(okHandler).ServeHTTP(w, r)
	return w
}

func errorCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var b struct {
		Error     struct{ Code, Message string }
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatalf("not json: %q", w.Body.String())
	}
	if b.RequestID == "" || b.RequestID != w.Header().Get(HeaderRequestID) {
		t.Fatalf("request id mismatch: %q vs %q", b.RequestID, w.Header().Get(HeaderRequestID))
	}
	return b.Error.Code
}

func TestPassesCleanRequestWithHeaders(t *testing.T) {
	g := newGuard(t, Config{})
	w := do(g, "GET", "/hello", "", nil)
	if w.Code != 204 {
		t.Fatal(w.Code)
	}
	if !strings.HasPrefix(w.Header().Get(HeaderRequestID), "lofr_") {
		t.Fatal("no request id")
	}
	if w.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "nonce-") {
		t.Fatal(w.Header())
	}
	if w2 := do(g, "GET", "/hello", "", nil); w2.Header().Get(HeaderRequestID) == w.Header().Get(HeaderRequestID) {
		t.Fatal("request ids repeat")
	}
}

func TestDisableHeaders(t *testing.T) {
	g := newGuard(t, Config{DisableHeaders: true})
	if w := do(g, "GET", "/", "", nil); w.Header().Get("Content-Security-Policy") != "" {
		t.Fatal("headers set though disabled")
	}
}

func TestInfoOnContextHasNonce(t *testing.T) {
	g := newGuard(t, Config{})
	var info *Info
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.5:1"
	w := httptest.NewRecorder()
	g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { info = FromContext(r.Context()) })).ServeHTTP(w, r)
	if info == nil || info.Nonce == "" || info.ClientIP != "203.0.113.5" || info.RequestID != w.Header().Get(HeaderRequestID) {
		t.Fatalf("%+v", info)
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "nonce-"+info.Nonce) {
		t.Fatal("nonce in context does not match the header")
	}
	if FromContext(context.Background()) != nil {
		t.Fatal("phantom info")
	}
}

func TestFailOpenWhenBundleUnavailable(t *testing.T) {
	bc := &lof.BundleClient{Key: key(), Fetch: func(context.Context, string) ([]byte, string, bool, error) { return nil, "", false, errors.New("down") }}
	g := newGuard(t, Config{Bundle: bc})
	if w := do(g, "GET", "/x", "", nil); w.Code != 204 {
		t.Fatal("must fail open:", w.Code)
	}
}

func TestFailClosedWhenBundleUnavailable(t *testing.T) {
	bc := &lof.BundleClient{Key: key(), Fetch: func(context.Context, string) ([]byte, string, bool, error) { return nil, "", false, errors.New("down") }}
	g := newGuard(t, Config{Bundle: bc, FailClosed: true})
	w := do(g, "GET", "/x", "", nil)
	if w.Code != 503 || errorCode(t, w) != "guard_unavailable" {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestRouteIPDenyBlocks(t *testing.T) {
	d := doc(route("1", "/api/**", map[string]any{"ip_deny": []any{"203.0.113.0/24"}}))
	g := newGuard(t, Config{Bundle: bundleClient(t, d)})
	w := do(g, "GET", "/api/x", "", nil)
	if w.Code != 403 || errorCode(t, w) != "ip_deny" {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := do(g, "GET", "/other", "", nil); w.Code != 204 {
		t.Fatal("unmatched route blocked", w.Code)
	}
	if w := do(g, "GET", "/api/x", "", func(r *http.Request) { r.RemoteAddr = "198.51.100.9:1" }); w.Code != 204 {
		t.Fatal("other address blocked", w.Code)
	}
}

func TestBundleBanBlocks(t *testing.T) {
	d := doc()
	d["bans"] = []any{map[string]any{"id": 1, "kind": "user_agent", "value": "*badbot*", "action": "block"}}
	g := newGuard(t, Config{Bundle: bundleClient(t, d)})
	if w := do(g, "GET", "/", "", func(r *http.Request) { r.Header.Set("User-Agent", "Mozilla BadBot/2") }); w.Code != 403 {
		t.Fatal(w.Code)
	}
}

func TestRateLimited429WithRetryAfter(t *testing.T) {
	d := doc(route("1", "/api/**", map[string]any{"rate": map[string]any{"per_ip": 2, "window_s": 60}}))
	g := newGuard(t, Config{Bundle: bundleClient(t, d)})
	for i := 0; i < 2; i++ {
		if w := do(g, "GET", "/api/x", "", nil); w.Code != 204 {
			t.Fatal(i, w.Code)
		}
	}
	w := do(g, "GET", "/api/x", "", nil)
	if w.Code != 429 || w.Header().Get("Retry-After") == "" || errorCode(t, w) != "rate_limited" {
		t.Fatal(w.Code, w.Header())
	}
}

func TestGlobalRateLimit(t *testing.T) {
	g := newGuard(t, Config{GlobalRate: &lof.RateRule{PerIP: 3, WindowS: 60}})
	var codes []int
	for i := 0; i < 5; i++ {
		codes = append(codes, do(g, "GET", "/", "", nil).Code)
	}
	if codes[2] != 204 || codes[3] != 429 || codes[4] != 429 {
		t.Fatal(codes)
	}
	if w := do(g, "GET", "/", "", func(r *http.Request) { r.RemoteAddr = "198.51.100.1:1" }); w.Code != 204 {
		t.Fatal("limit is per ip")
	}
}

func TestBodyLimitByContentLengthAndStream(t *testing.T) {
	g := newGuard(t, Config{MaxBody: 100, WAFMode: "off"})
	if w := do(g, "POST", "/x", strings.Repeat("a", 200), nil); w.Code != 413 || errorCode(t, w) != "body_too_large" {
		t.Fatal(w.Code, w.Body.String())
	}
	// Unknown length (chunked): MaxBytesReader stops the read; the handler sees an error.
	var readErr error
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, readErr = io.ReadAll(r.Body); w.WriteHeader(204) })
	r := httptest.NewRequest("POST", "/x", io.NopCloser(strings.NewReader(strings.Repeat("a", 500))))
	r.ContentLength = -1
	r.RemoteAddr = "203.0.113.5:1"
	g.Middleware(h).ServeHTTP(httptest.NewRecorder(), r)
	if readErr == nil {
		t.Fatal("streamed oversized body was not cut off")
	}
	if w := do(g, "POST", "/x", strings.Repeat("a", 100), nil); w.Code != 204 {
		t.Fatal("body at the limit refused", w.Code)
	}
}

func TestRouteMaxBodyOverridesDefault(t *testing.T) {
	d := doc(route("1", "/small", map[string]any{"max_body_kb": 1}))
	g := newGuard(t, Config{Bundle: bundleClient(t, d), WAFMode: "off"})
	// The bundle refuses by Content-Length (block -> 403, contract §R); a streamed body is cut at the same limit.
	if w := do(g, "POST", "/small", strings.Repeat("a", 2000), nil); w.Code != 403 || errorCode(t, w) != "body_too_large" {
		t.Fatal(w.Code)
	}
	var readErr error
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, readErr = io.ReadAll(r.Body); w.WriteHeader(204) })
	r := httptest.NewRequest("POST", "/small", io.NopCloser(strings.NewReader(strings.Repeat("a", 2000))))
	r.ContentLength = -1
	r.RemoteAddr = "203.0.113.5:1"
	g.Middleware(h).ServeHTTP(httptest.NewRecorder(), r)
	if readErr == nil {
		t.Fatal("streamed body over the route limit was not cut off")
	}
	if w := do(g, "POST", "/big", strings.Repeat("a", 2000), nil); w.Code != 204 {
		t.Fatal(w.Code)
	}
}

func TestWAFBlockModeAndBodyIsRestored(t *testing.T) {
	g := newGuard(t, Config{WAFMode: "block"})
	w := do(g, "GET", "/search?q=1+UNION+SELECT+password+FROM+users", "", nil)
	if w.Code != 403 || errorCode(t, w) != "waf_block" {
		t.Fatal(w.Code, w.Body.String())
	}
	var got string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
		w.WriteHeader(204)
	})
	r := httptest.NewRequest("POST", "/note", strings.NewReader(`{"text":"hello"}`))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "203.0.113.5:1"
	rec := httptest.NewRecorder()
	g.Middleware(h).ServeHTTP(rec, r)
	if rec.Code != 204 || got != `{"text":"hello"}` {
		t.Fatal("handler lost the body:", rec.Code, got)
	}
	r = httptest.NewRequest("POST", "/note", strings.NewReader(`{"text":"<script>alert(1)</script>"}`))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "203.0.113.5:1"
	rec = httptest.NewRecorder()
	g.Middleware(h).ServeHTTP(rec, r)
	if rec.Code != 403 {
		t.Fatal("json body attack passed", rec.Code)
	}
}

func TestWAFReportOnlyDefault(t *testing.T) {
	g := newGuard(t, Config{})
	w := do(g, "GET", "/x?q=<script>alert(1)</script>", "", nil)
	if w.Code != 204 || w.Header().Get("LOF-WAF") != "report" {
		t.Fatal(w.Code, w.Header())
	}
}

func TestRouteWAFRuleOverridesMode(t *testing.T) {
	d := doc(route("1", "/pay/**", map[string]any{"waf": "block"}), route("2", "/**", map[string]any{"waf": "off"}))
	g := newGuard(t, Config{Bundle: bundleClient(t, d)})
	if w := do(g, "GET", "/pay/x?q='+or+'1'='1", "", nil); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := do(g, "GET", "/other?q='+or+'1'='1", "", nil); w.Code != 204 || w.Header().Get("LOF-WAF") != "" {
		t.Fatal(w.Code)
	}
}

func csrfCfg() *CSRFConfig {
	return &CSRFConfig{Secrets: [][]byte{[]byte(strings.Repeat("s", 32))}, SessionID: func(r *http.Request) string { return r.Header.Get("X-Session") }}
}

func TestCSRFFlow(t *testing.T) {
	g := newGuard(t, Config{CSRF: csrfCfg()})
	// Issue a token for session s1 through the guard helper.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/form", nil)
	req.Header.Set("X-Session", "s1")
	tok, err := g.IssueCSRF(rec, req)
	if err != nil || tok == "" {
		t.Fatal(err)
	}
	ck := rec.Result().Cookies()[0]
	if ck.Name != "lof_csrf" || !ck.Secure || ck.HttpOnly || ck.SameSite != http.SameSiteLaxMode {
		t.Fatalf("%+v", ck)
	}
	post := func(mod func(r *http.Request)) int {
		return do(g, "POST", "/transfer", "x=1", func(r *http.Request) {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("X-Session", "s1")
			mod(r)
		}).Code
	}
	if c := post(func(r *http.Request) { r.AddCookie(ck); r.Header.Set("X-CSRF-Token", tok) }); c != 204 {
		t.Fatal("valid pair refused", c)
	}
	if c := post(func(r *http.Request) {}); c != 403 {
		t.Fatal("no token accepted", c)
	}
	if c := post(func(r *http.Request) { r.AddCookie(ck) }); c != 403 {
		t.Fatal("cookie only accepted", c)
	}
	if c := post(func(r *http.Request) {
		r.AddCookie(ck)
		r.Header.Set("X-CSRF-Token", tok)
		r.Header.Set("X-Session", "other")
	}); c != 403 {
		t.Fatal("token of another session accepted", c)
	}
	if c := post(func(r *http.Request) {
		r.AddCookie(ck)
		r.Header.Set("X-CSRF-Token", tok)
		r.Header.Set("Origin", "https://evil.example")
	}); c != 403 {
		t.Fatal("foreign origin accepted", c)
	}
	if c := post(func(r *http.Request) {
		r.AddCookie(ck)
		r.Header.Set("X-CSRF-Token", tok)
		r.Header.Set("Origin", "http://"+r.Host)
	}); c != 204 {
		t.Fatal("same origin refused", c)
	}
	if w := do(g, "GET", "/transfer", "", func(r *http.Request) { r.Header.Set("X-Session", "s1") }); w.Code != 204 {
		t.Fatal("GET must not need a token")
	}
}

func TestCSRFNoSessionAndExemptAndAllowedOrigin(t *testing.T) {
	c := csrfCfg()
	c.Exempt = func(r *http.Request) bool { return r.Header.Get("Authorization") != "" }
	c.AllowedOrigins = []string{"https://app.example.com"}
	g := newGuard(t, Config{CSRF: c})
	if w := do(g, "POST", "/login", "x=1", nil); w.Code != 204 {
		t.Fatal("no session: nothing to forge", w.Code)
	}
	if w := do(g, "POST", "/api", "x=1", func(r *http.Request) { r.Header.Set("X-Session", "s"); r.Header.Set("Authorization", "Bearer x") }); w.Code != 204 {
		t.Fatal("exempt request refused", w.Code)
	}
	if w := do(g, "POST", "/login", "x=1", func(r *http.Request) { r.Header.Set("Origin", "https://app.example.com") }); w.Code != 204 {
		t.Fatal("allowed origin refused", w.Code)
	}
}

func TestRequireChallengeAndPassVerification(t *testing.T) {
	d := doc(route("1", "/signup", map[string]any{"require_challenge": true}))
	var verified atomic.Int32
	g := newGuard(t, Config{Bundle: bundleClient(t, d), VerifyPass: func(ctx context.Context, tok, ip, ua string) (JSON, error) {
		verified.Add(1)
		return JSON{"valid": tok == "lofc_good.sig", "verdict": "human"}, nil
	}})
	w := do(g, "POST", "/signup", "x", nil)
	if w.Code != 401 || w.Header().Get(HeaderChallenge) != "required" || errorCode(t, w) != "challenge_required" {
		t.Fatal(w.Code, w.Header())
	}
	if w := do(g, "POST", "/signup", "x", func(r *http.Request) { r.Header.Set(HeaderPass, "lofc_good.sig") }); w.Code != 204 {
		t.Fatal("valid pass refused", w.Code)
	}
	if w := do(g, "POST", "/signup", "x", func(r *http.Request) { r.Header.Set(HeaderPass, "lofc_replayed.sig") }); w.Code != 401 {
		t.Fatal("invalid pass accepted", w.Code)
	}
	if w := do(g, "POST", "/signup", "x", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "lof_pass", Value: "lofc_good.sig"}) }); w.Code != 204 {
		t.Fatal("cookie pass refused", w.Code)
	}
	if verified.Load() != 3 {
		t.Fatal("pass verification calls:", verified.Load())
	}
	if w := do(g, "GET", "/home", "", func(r *http.Request) { r.Header.Set(HeaderPass, "lofc_good.sig") }); w.Code != 204 || verified.Load() != 3 {
		t.Fatal("passes must only be verified on routes that use them")
	}
}

func TestChallengeTokenHeaderIsUsedAndLegacyAliasStillWorks(t *testing.T) {
	d := doc(route("1", "/signup", map[string]any{"require_challenge": true}))
	var seen []string
	g := newGuard(t, Config{Bundle: bundleClient(t, d), VerifyPass: func(ctx context.Context, tok, ip, ua string) (JSON, error) {
		seen = append(seen, tok)
		return JSON{"valid": true, "verdict": "human"}, nil
	}})
	if w := do(g, "POST", "/signup", "x", func(r *http.Request) { r.Header.Set("LOF-Challenge-Token", "lofc_new.sig") }); w.Code != 204 {
		t.Fatal("LOF-Challenge-Token refused", w.Code)
	}
	if w := do(g, "POST", "/signup", "x", func(r *http.Request) {
		r.Header.Set("LOF-Challenge-Token", "lofc_new.sig")
		r.Header.Set("LOF-Pass", "lofc_old.sig")
	}); w.Code != 204 {
		t.Fatal(w.Code)
	}
	if w := do(g, "POST", "/signup", "x", func(r *http.Request) { r.Header.Set("LOF-Pass", "lofc_old.sig") }); w.Code != 204 {
		t.Fatal("legacy LOF-Pass alias refused", w.Code)
	}
	if len(seen) != 3 || seen[0] != "lofc_new.sig" || seen[1] != "lofc_new.sig" || seen[2] != "lofc_old.sig" {
		t.Fatal("verified tokens:", seen)
	}
}

func TestPassVerificationErrorTreatedAsNoPass(t *testing.T) {
	d := doc(route("1", "/signup", map[string]any{"require_challenge": true}))
	g := newGuard(t, Config{Bundle: bundleClient(t, d), VerifyPass: func(context.Context, string, string, string) (JSON, error) { return nil, errors.New("down") }})
	if w := do(g, "POST", "/signup", "x", func(r *http.Request) { r.Header.Set(HeaderPass, "lofc_a.b") }); w.Code != 401 {
		t.Fatal(w.Code)
	}
}

func botGuard(t *testing.T, verdict string, err error, extra func(c *Config)) (*Guard, *atomic.Int32) {
	d := doc(route("1", "/login", map[string]any{"bots": "allow_verified", "ai_agents": "block"}))
	var calls atomic.Int32
	cfg := Config{Bundle: bundleClient(t, d), Classify: func(ctx context.Context, req JSON) (JSON, error) {
		calls.Add(1)
		if err != nil {
			return nil, err
		}
		return JSON{"verdict": verdict, "bot_score": 90}, nil
	}}
	if extra != nil {
		extra(&cfg)
	}
	return newGuard(t, cfg), &calls
}

func TestBotVerdictsDriveBundleRules(t *testing.T) {
	for _, c := range []struct {
		verdict string
		code    int
		reason  string
	}{{"human", 204, ""}, {"likely_human", 204, ""}, {"verified_bot", 204, ""}, {"bot", 403, "bot_block"}, {"ai_agent", 403, "ai_agent_block"}, {"suspicious", 401, "bot_challenge"}} {
		g, _ := botGuard(t, c.verdict, nil, nil)
		w := do(g, "POST", "/login", "x", nil)
		if w.Code != c.code {
			t.Errorf("%s: %d", c.verdict, w.Code)
			continue
		}
		if c.reason != "" && errorCode(t, w) != c.reason {
			t.Errorf("%s: %s", c.verdict, errorCode(t, w))
		}
	}
}

func TestClassifyOnlyOnRoutesWithBotRules(t *testing.T) {
	g, calls := botGuard(t, "human", nil, nil)
	do(g, "GET", "/public", "", nil)
	if calls.Load() != 0 {
		t.Fatal("classify called for a route without bot rules")
	}
	do(g, "POST", "/login", "x", nil)
	if calls.Load() != 1 {
		t.Fatal(calls.Load())
	}
}

func TestClassifyResultIsCachedPerIPAndUA(t *testing.T) {
	g, calls := botGuard(t, "human", nil, nil)
	for i := 0; i < 5; i++ {
		do(g, "POST", "/login", "x", nil)
	}
	if calls.Load() != 1 {
		t.Fatal("classify not cached:", calls.Load())
	}
	do(g, "POST", "/login", "x", func(r *http.Request) { r.Header.Set("User-Agent", "different") })
	if calls.Load() != 2 {
		t.Fatal(calls.Load())
	}
}

func TestClassifyErrorFailsOpenOrClosed(t *testing.T) {
	g, _ := botGuard(t, "", errors.New("down"), nil)
	if w := do(g, "POST", "/login", "x", nil); w.Code != 204 {
		t.Fatal("must fail open", w.Code)
	}
	g2, _ := botGuard(t, "", errors.New("down"), func(c *Config) { c.FailClosed = true })
	if w := do(g2, "POST", "/login", "x", nil); w.Code != 503 {
		t.Fatal("must fail closed", w.Code)
	}
}

func TestClassifyTimeoutFailsOpen(t *testing.T) {
	d := doc(route("1", "/login", map[string]any{"bots": "block"}))
	g := newGuard(t, Config{Bundle: bundleClient(t, d), Timeout: 30 * time.Millisecond, Classify: func(ctx context.Context, req JSON) (JSON, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}})
	start := time.Now()
	if w := do(g, "POST", "/login", "x", nil); w.Code != 204 {
		t.Fatal(w.Code)
	}
	if time.Since(start) > time.Second {
		t.Fatal("slow classify stalled the request")
	}
}

func TestClassifyRequestShapeHasNoSecrets(t *testing.T) {
	var got JSON
	d := doc(route("1", "/login", map[string]any{"bots": "block"}))
	g := newGuard(t, Config{Bundle: bundleClient(t, d), AccountOf: func(*http.Request) string { return "acct_1" }, Classify: func(ctx context.Context, req JSON) (JSON, error) {
		got = req
		return JSON{"verdict": "human"}, nil
	}})
	do(g, "POST", "/login?token=abc", "x", func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer secret")
		r.Header.Set("Cookie", "sid=secret")
		r.Header.Set("Accept-Language", "en-NG")
	})
	b, _ := json.Marshal(got)
	s := string(b)
	if strings.Contains(s, "secret") || strings.Contains(s, "token=abc") {
		t.Fatal("credentials sent to classify:", s)
	}
	if got["ip"] != "203.0.113.5" || got["account_ref"] != "acct_1" || got["path"] != "/login" || !strings.Contains(s, "en-NG") {
		t.Fatal(s)
	}
}

func TestTarpitDelaysConfirmedBots(t *testing.T) {
	g, _ := botGuard(t, "bot", nil, func(c *Config) { c.Tarpit = 120 * time.Millisecond })
	start := time.Now()
	w := do(g, "POST", "/login", "x", nil)
	if w.Code != 403 || time.Since(start) < 100*time.Millisecond {
		t.Fatal("no delay:", w.Code, time.Since(start))
	}
	// A normal block is not delayed.
	d := doc(route("1", "/x", map[string]any{"ip_deny": []any{"203.0.113.0/24"}}))
	g2 := newGuard(t, Config{Bundle: bundleClient(t, d), Tarpit: time.Second})
	start = time.Now()
	do(g2, "GET", "/x", "", nil)
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("non-bot block was tarpitted")
	}
}

func TestTarpitIsBoundedAndCancellable(t *testing.T) {
	g, _ := botGuard(t, "bot", nil, func(c *Config) { c.Tarpit = 5 * time.Second; c.MaxTarpits = 1 })
	r := httptest.NewRequest("POST", "/login", strings.NewReader("x"))
	r.RemoteAddr = "203.0.113.5:1"
	ctx, cancel := context.WithCancel(r.Context())
	r = r.WithContext(ctx)
	done := make(chan struct{})
	go func() { g.Middleware(okHandler).ServeHTTP(httptest.NewRecorder(), r); close(done) }()
	time.Sleep(50 * time.Millisecond)
	// Second concurrent bot: the slot is taken, so it is refused at once instead of piling up goroutines.
	start := time.Now()
	r2 := httptest.NewRequest("POST", "/login", strings.NewReader("x"))
	r2.RemoteAddr = "203.0.113.6:1"
	w2 := httptest.NewRecorder()
	g.Middleware(okHandler).ServeHTTP(w2, r2)
	if w2.Code != 403 || time.Since(start) > time.Second {
		t.Fatal("tarpit not bounded:", w2.Code, time.Since(start))
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("tarpit ignored cancellation")
	}
}

func assessGuard(t *testing.T, decision string, err error, extra func(c *Config)) *Guard {
	d := doc(route("1", "/transfers", map[string]any{"assess_event": "transfer"}))
	cfg := Config{Bundle: bundleClient(t, d), Assess: func(ctx context.Context, req JSON) (JSON, error) {
		if err != nil {
			return nil, err
		}
		return JSON{"decision": decision, "assessment_id": "asm_1"}, nil
	}}
	if extra != nil {
		extra(&cfg)
	}
	return newGuard(t, cfg)
}

func TestAssessDecisionsMapToResponses(t *testing.T) {
	cases := []struct {
		decision string
		code     int
		header   string
	}{{"allow", 204, ""}, {"review", 204, "review"}, {"deny", 403, ""}, {"step_up", 401, ""}}
	for _, c := range cases {
		g := assessGuard(t, c.decision, nil, nil)
		w := do(g, "POST", "/transfers", `{"amount_kobo":5}`, nil)
		if w.Code != c.code {
			t.Errorf("%s: %d", c.decision, w.Code)
		}
		if c.header != "" && w.Header().Get(HeaderDecision) != c.header {
			t.Errorf("%s: header %q", c.decision, w.Header().Get(HeaderDecision))
		}
		if c.decision == "step_up" && w.Header().Get(HeaderChallenge) != "step_up" {
			t.Errorf("step_up header %q", w.Header().Get(HeaderChallenge))
		}
	}
}

func TestAssessReviewCallsHook(t *testing.T) {
	var got JSON
	g := assessGuard(t, "review", nil, func(c *Config) { c.OnReview = func(r *http.Request, a JSON) { got = a } })
	do(g, "POST", "/transfers", "x", nil)
	if got["assessment_id"] != "asm_1" {
		t.Fatal(got)
	}
}

func TestAssessErrorFailOpenAndClosed(t *testing.T) {
	g := assessGuard(t, "", errors.New("down"), nil)
	if w := do(g, "POST", "/transfers", "x", nil); w.Code != 204 {
		t.Fatal(w.Code)
	}
	g2 := assessGuard(t, "", errors.New("down"), func(c *Config) { c.FailClosed = true })
	if w := do(g2, "POST", "/transfers", "x", nil); w.Code != 503 {
		t.Fatal(w.Code)
	}
}

func TestAssessBuilderAndDefaultRequest(t *testing.T) {
	var got JSON
	g := assessGuard(t, "allow", nil, func(c *Config) {
		c.Assess = func(ctx context.Context, req JSON) (JSON, error) { got = req; return JSON{"decision": "allow"}, nil }
	})
	do(g, "POST", "/transfers", "x", nil)
	if got["event"] != "transfer" || got["ip"] != "203.0.113.5" || !strings.HasPrefix(got["event_id"].(string), "lofr_") {
		t.Fatal(got)
	}
	g2 := assessGuard(t, "allow", nil, func(c *Config) {
		c.Assess = func(ctx context.Context, req JSON) (JSON, error) { got = req; return JSON{"decision": "allow"}, nil }
		c.AssessBuilder = func(r *http.Request, event any, info *Info) (JSON, bool) {
			return JSON{"event": event, "amount_kobo": 1234, "event_id": info.RequestID}, true
		}
	})
	do(g2, "POST", "/transfers", "x", nil)
	if got["amount_kobo"] != 1234 {
		t.Fatal(got)
	}
	called := false
	g3 := assessGuard(t, "deny", nil, func(c *Config) {
		c.AssessBuilder = func(*http.Request, any, *Info) (JSON, bool) { called = true; return nil, false }
	})
	if w := do(g3, "POST", "/transfers", "x", nil); w.Code != 204 || !called {
		t.Fatal("builder opt-out ignored", w.Code)
	}
}

func TestAssessOnlyOnConfiguredRoutes(t *testing.T) {
	var n atomic.Int32
	g := assessGuard(t, "allow", nil, func(c *Config) {
		c.Assess = func(context.Context, JSON) (JSON, error) { n.Add(1); return JSON{"decision": "allow"}, nil }
	})
	do(g, "GET", "/other", "", nil)
	do(g, "POST", "/transfers", "x", nil)
	if n.Load() != 1 {
		t.Fatal(n.Load())
	}
}

func TestEventsAreBatchedAndFlushedOnClose(t *testing.T) {
	var mu sync.Mutex
	var batches [][]JSON
	g, err := New(Config{Logger: slogDiscard(), EventBatch: 3, EventInterval: time.Hour, SendEvents: func(ctx context.Context, ev []JSON) error {
		mu.Lock()
		defer mu.Unlock()
		batches = append(batches, append([]JSON(nil), ev...))
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 7; i++ {
		do(g, "GET", "/p"+string(rune('a'+i))+"?secret=1", "", nil)
	}
	if err := g.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	total := 0
	for _, b := range batches {
		if len(b) > 3 {
			t.Fatal("batch above EventBatch:", len(b))
		}
		total += len(b)
		for _, e := range b {
			if strings.Contains(e["path"].(string), "secret") || e["ip"] != "203.0.113.5" || e["status"] != 204 || e["at"] == "" {
				t.Fatal(e)
			}
		}
	}
	if total != 7 {
		t.Fatal("events lost on close:", total)
	}
}

func TestEventQueueIsBoundedAndNeverBlocks(t *testing.T) {
	release := make(chan struct{})
	g, _ := New(Config{Logger: slogDiscard(), EventQueue: 4, EventBatch: 1, EventInterval: time.Hour, SendEvents: func(ctx context.Context, ev []JSON) error {
		<-release
		return nil
	}})
	start := time.Now()
	for i := 0; i < 200; i++ {
		do(g, "GET", "/x", "", nil)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("a stuck sink slowed requests")
	}
	if g.DroppedEvents() == 0 {
		t.Fatal("nothing dropped from a full queue")
	}
	close(release)
	_ = g.Close(context.Background())
}

func TestEventsRecordBlockedRequests(t *testing.T) {
	var mu sync.Mutex
	var seen []JSON
	d := doc(route("1", "/.env", map[string]any{"ip_deny": []any{"203.0.113.0/24"}}))
	g, _ := New(Config{Logger: slogDiscard(), Bundle: bundleClient(t, d), EventInterval: time.Hour, SendEvents: func(ctx context.Context, ev []JSON) error {
		mu.Lock()
		seen = append(seen, ev...)
		mu.Unlock()
		return nil
	}})
	do(g, "GET", "/.env", "", nil)
	if err := g.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || seen[0]["status"] != 403 || seen[0]["path"] != "/.env" {
		t.Fatal(seen)
	}
	_ = g.Close(context.Background())
}

func TestSetStatusForFrameworkWriters(t *testing.T) {
	var mu sync.Mutex
	var seen []JSON
	g, _ := New(Config{Logger: slogDiscard(), EventInterval: time.Hour, SendEvents: func(ctx context.Context, ev []JSON) error {
		mu.Lock()
		seen = append(seen, ev...)
		mu.Unlock()
		return nil
	}})
	r := httptest.NewRequest("GET", "/x", nil)
	r.RemoteAddr = "203.0.113.5:1"
	ok := g.Serve(httptest.NewRecorder(), r, func(w http.ResponseWriter, r *http.Request) { FromContext(r.Context()).SetStatus(418) })
	_ = g.Flush(context.Background())
	mu.Lock()
	defer mu.Unlock()
	if !ok || len(seen) != 1 || seen[0]["status"] != 418 {
		t.Fatal(ok, seen)
	}
	_ = g.Close(context.Background())
}

func TestServeReportsWhetherNextRan(t *testing.T) {
	d := doc(route("1", "/x", map[string]any{"ip_deny": []any{"203.0.113.0/24"}}))
	g := newGuard(t, Config{Bundle: bundleClient(t, d)})
	ran := false
	r := httptest.NewRequest("GET", "/x", nil)
	r.RemoteAddr = "203.0.113.5:1"
	if g.Serve(httptest.NewRecorder(), r, func(http.ResponseWriter, *http.Request) { ran = true }) || ran {
		t.Fatal("blocked request reached next")
	}
}

func TestClientIPTrustedProxies(t *testing.T) {
	g := newGuard(t, Config{TrustedProxies: []string{"10.0.0.0/8", "192.168.1.1"}})
	mk := func(remote, xff string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		return g.clientIP(r)
	}
	cases := []struct{ remote, xff, want string }{
		{"203.0.113.5:1", "", "203.0.113.5"},
		{"203.0.113.5:1", "1.2.3.4", "203.0.113.5"}, // untrusted peer: header is a lie
		{"10.0.0.2:1", "198.51.100.7", "198.51.100.7"},
		{"10.0.0.2:1", "6.6.6.6, 198.51.100.7, 10.0.0.9", "198.51.100.7"}, // spoofed left entry ignored
		{"10.0.0.2:1", "198.51.100.7, garbage", "10.0.0.2"},
		{"10.0.0.2:1", "", "10.0.0.2"},
		{"[::ffff:10.0.0.2]:1", "198.51.100.7", "198.51.100.7"},
		{"192.168.1.1:1", "2001:db8::5", "2001:db8::5"},
		{"bad", "", ""},
	}
	for _, c := range cases {
		if got := mk(c.remote, c.xff); got != c.want {
			t.Errorf("%s %q -> %q, want %q", c.remote, c.xff, got, c.want)
		}
	}
	g2 := newGuard(t, Config{TrustedProxies: []string{"10.0.0.0/8"}, IPHeader: "CF-Connecting-IP"})
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.2:1"
	r.Header.Set("CF-Connecting-IP", "198.51.100.8")
	if g2.clientIP(r) != "198.51.100.8" {
		t.Fatal("ip header from trusted proxy ignored")
	}
	r.RemoteAddr = "203.0.113.5:1"
	if g2.clientIP(r) != "203.0.113.5" {
		t.Fatal("ip header from an untrusted peer honoured")
	}
}

func TestNewValidatesConfig(t *testing.T) {
	if _, err := New(Config{TrustedProxies: []string{"nope"}}); err == nil {
		t.Fatal("bad proxy accepted")
	}
	if _, err := New(Config{CSRF: &CSRFConfig{}}); err == nil {
		t.Fatal("csrf without secrets accepted")
	}
	if _, err := New(Config{CSRF: &CSRFConfig{Secrets: [][]byte{[]byte("short")}}}); err == nil {
		t.Fatal("short csrf secret accepted")
	}
	if _, err := New(Config{BundleKey: key()}); err == nil {
		t.Fatal("bundle key without a client accepted")
	}
	if _, err := New(Config{Headers: lof.HeaderOptions{ScriptSrc: []string{"a b"}}}); err == nil {
		t.Fatal("bad header options accepted")
	}
}

func TestDeclaredAIAgent(t *testing.T) {
	for _, ua := range []string{"Mozilla/5.0 (compatible; GPTBot/1.1)", "ClaudeBot/1.0", "Perplexity-User", "Mozilla ChatGPT-User/1.0"} {
		if !DeclaredAIAgent(ua) {
			t.Errorf("%q not detected", ua)
		}
	}
	for _, ua := range []string{"Mozilla/5.0 (Windows NT 10.0) Chrome/120", "curl/8.0", "Googlebot/2.1", ""} {
		if DeclaredAIAgent(ua) {
			t.Errorf("%q wrongly detected", ua)
		}
	}
	// Decisions follow the server: the bundle's ai_agent_uas list marks declared agents, the local hint does not.
	d := doc(route("1", "/**", map[string]any{"ai_agents": "block"}))
	g := newGuard(t, Config{Bundle: bundleClient(t, d)})
	gpt := func(r *http.Request) { r.Header.Set("User-Agent", "GPTBot/1.1") }
	if w := do(g, "GET", "/x", "", gpt); w.Code != 204 {
		t.Fatal("agent blocked although the bundle lists no agent user agents", w.Code)
	}
	d["ai_agent_uas"] = []any{"GPTBot"}
	g2 := newGuard(t, Config{Bundle: bundleClient(t, d)})
	if w := do(g2, "GET", "/x", "", gpt); w.Code != 403 || errorCode(t, w) != "ai_agent_block" {
		t.Fatal("agent in ai_agent_uas not blocked", w.Code)
	}
}

func TestHeaderOptionsAreUsed(t *testing.T) {
	g := newGuard(t, Config{Headers: lof.HeaderOptions{API: true}})
	w := do(g, "GET", "/", "", nil)
	if !strings.HasPrefix(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatal(w.Header().Get("Content-Security-Policy"))
	}
}

func TestGuardIsRaceFree(t *testing.T) {
	d := doc(route("1", "/api/**", map[string]any{"rate": map[string]any{"per_ip": 50, "window_s": 60}, "bots": "challenge", "assess_event": "x", "waf": "block"}))
	var mu sync.Mutex
	sent := 0
	g, _ := New(Config{Logger: slogDiscard(), Bundle: bundleClient(t, d), EventBatch: 10, EventInterval: 5 * time.Millisecond,
		Classify: func(ctx context.Context, req JSON) (JSON, error) { return JSON{"verdict": "human"}, nil },
		Assess:   func(ctx context.Context, req JSON) (JSON, error) { return JSON{"decision": "allow"}, nil },
		SendEvents: func(ctx context.Context, ev []JSON) error {
			mu.Lock()
			sent += len(ev)
			mu.Unlock()
			return nil
		}, CSRF: csrfCfg()})
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				body := ""
				if j%2 == 0 {
					body = `{"a":"b"}`
				}
				m := "GET"
				if body != "" {
					m = "POST"
				}
				do(g, m, "/api/x?i="+string(rune('a'+i%26)), body, func(r *http.Request) {
					r.RemoteAddr = "203.0.113." + string(rune('1'+i%9)) + ":1"
					r.Header.Set("Content-Type", "application/json")
				})
			}
		}(i)
	}
	wg.Wait()
	if err := g.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if sent+int(g.DroppedEvents()) != 32*20 {
		t.Fatalf("events: sent %d dropped %d, want %d", sent, g.DroppedEvents(), 32*20)
	}
}

func TestRepeatedCloseAndFlushAfterClose(t *testing.T) {
	g, _ := New(Config{Logger: slogDiscard(), SendEvents: func(context.Context, []JSON) error { return nil }})
	if err := g.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := g.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	do(g, "GET", "/late", "", nil) // must not panic after close
}

func TestSlowBodyIsCutByReadDeadline(t *testing.T) {
	g := newGuard(t, Config{BodyTimeout: 200 * time.Millisecond, WAFMode: "off"})
	var readErr atomic.Value
	ts := httptest.NewServer(g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		if err != nil {
			readErr.Store(err.Error())
			w.WriteHeader(408)
			return
		}
		w.WriteHeader(204)
	})))
	defer ts.Close()
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte("a"))
		time.Sleep(1500 * time.Millisecond)
		_, _ = pw.Write([]byte("b"))
		_ = pw.Close()
	}()
	req, _ := http.NewRequest("POST", ts.URL, pr)
	req.Header.Set("Content-Type", "application/octet-stream")
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		resp.Body.Close()
	}
	if time.Since(start) > 1200*time.Millisecond {
		t.Fatal("slow body was waited for:", time.Since(start))
	}
	if readErr.Load() == nil && err == nil {
		t.Fatal("slow request was not cut off")
	}
}

func TestRouteWAFIsJudgedBeforeRequireChallenge(t *testing.T) {
	// Server order: waf comes before require_challenge, so an attack on a challenge route is a 403, not a 401.
	d := doc(route("8", "/api/secure/*/pay", map[string]any{"waf": "block", "require_challenge": true}))
	g := newGuard(t, Config{Bundle: bundleClient(t, d)})
	w := do(g, "GET", "/api/secure/1/pay?q='+or+'1'='1", "", nil)
	if w.Code != 403 || errorCode(t, w) != "waf_block" {
		t.Fatal(w.Code, w.Body.String())
	}
	var info *Info
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { info = FromContext(r.Context()); w.WriteHeader(204) })
	r := httptest.NewRequest("GET", "/api/secure/1/pay", nil)
	r.RemoteAddr = "203.0.113.5:1"
	rec := httptest.NewRecorder()
	g.Middleware(h).ServeHTTP(rec, r)
	if rec.Code != 401 || rec.Header().Get(HeaderChallenge) != "required" || errorCode(t, rec) != "challenge_required" || info != nil {
		t.Fatal(rec.Code, rec.Body.String())
	}
}

func TestPerAccountRateFeedsTheEvaluator(t *testing.T) {
	d := doc(route("2", "/pay", map[string]any{"rate": map[string]any{"per_account": 1, "window_s": 60}}))
	g := newGuard(t, Config{Bundle: bundleClient(t, d), WAFMode: "off", AccountOf: func(r *http.Request) string { return r.Header.Get("X-Acct") }})
	acct := func(a string) func(*http.Request) { return func(r *http.Request) { r.Header.Set("X-Acct", a) } }
	if w := do(g, "POST", "/pay", "x", acct("a1")); w.Code != 204 {
		t.Fatal(w.Code)
	}
	if w := do(g, "POST", "/pay", "x", acct("a1")); w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatal(w.Code)
	}
	if w := do(g, "POST", "/pay", "x", acct("a2")); w.Code != 204 {
		t.Fatal("other account limited", w.Code)
	}
	if w := do(g, "POST", "/pay", "x", nil); w.Code != 204 {
		t.Fatal("no account: per_account does not apply", w.Code)
	}
}
