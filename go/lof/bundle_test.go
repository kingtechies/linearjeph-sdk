package lof

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func bundleKey() string { return "lofbk_" + strings.Repeat("A", 43) }

func mkBundle(t *testing.T, doc map[string]any) []byte {
	t.Helper()
	sig, err := SignBundle(doc, bundleKey())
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

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func sampleDoc() map[string]any {
	return map[string]any{
		"version": 7, "issued_at": "2026-12-20T10:00:00Z",
		"allow": []any{map[string]any{"kind": "ip", "value": "203.0.113.10"}},
		"routes": []any{
			map[string]any{"id": 1, "pattern": "/api/transfers/*", "methods": []any{"POST"}, "rules": map[string]any{
				"ip_deny": []any{"198.51.100.0/24"}, "country_deny": []any{"kp"}, "asn_deny": []any{64500},
				"block_tor": true, "block_datacenter": true, "bots": "allow_verified", "ai_agents": "block",
				"rate": map[string]any{"per_ip": 3, "per_account": 2, "window_s": 60}, "max_body_kb": 4,
				"waf": "block", "require_challenge": true, "assess_event": "transfer",
			}},
			map[string]any{"id": "admin", "pattern": "/admin/**", "rules": map[string]any{
				"ip_allow": []any{"192.0.2.0/28"}, "hours": map[string]any{"tz": "Africa/Lagos", "allow": []any{[]any{"08:00", "20:00"}}},
			}},
			map[string]any{"id": "open", "pattern": "/**", "rules": map[string]any{"waf": "report"}},
		},
		"bans": []any{
			map[string]any{"id": 11, "kind": "ip", "value": "203.0.113.10", "action": "block"},
			map[string]any{"id": 12, "kind": "cidr", "value": "100.64.0.0/10", "action": "challenge"},
			map[string]any{"id": 13, "kind": "account", "value": "acct_bad", "action": "block", "scope": map[string]any{"routes": []any{1}}},
			map[string]any{"id": 14, "kind": "user_agent", "value": "*sqlmap*", "action": "block"},
			map[string]any{"id": 15, "kind": "country", "value": "RU", "action": "review"},
			map[string]any{"id": 16, "kind": "device", "value": "dev_x", "action": "block", "expires_at": "2000-01-01T00:00:00Z"},
			map[string]any{"id": 18, "kind": "asn", "value": "AS64666", "action": "block"},
		},
		"intel": map[string]any{
			"tor_cidrs":                []any{"185.220.101.0/24"},
			"datacenter_cidrs_compact": []any{"34.0.0.0/9", "bad-cidr"},
			"indicators":               []any{map[string]any{"type": "ip", "value": "45.9.9.9", "action": "block"}},
		},
	}
}

func parseSample(t *testing.T) *Bundle {
	t.Helper()
	b, err := ParseBundle(mkBundle(t, sampleDoc()), bundleKey())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBundleSignatureVerifies(t *testing.T) {
	b := parseSample(t)
	if b.Version != 7 || len(b.Routes) != 3 || len(b.Bans) != 7 || b.Routes[0].ID != "1" || b.Routes[1].ID != "admin" {
		t.Fatalf("%+v", b)
	}
	if len(b.Warnings) == 0 || !strings.Contains(strings.Join(b.Warnings, "|"), "datacenter_cidrs_compact") {
		t.Fatal("bad CIDR should be reported:", b.Warnings)
	}
}

func TestBundleSignatureIsOverCanonicalForm(t *testing.T) {
	// Same document, different key order and whitespace: same signature.
	doc := `{"version":1,"routes":[{"pattern":"/a","id":"x"}],"issued_at":"t"}`
	var m map[string]any
	d := json.NewDecoder(strings.NewReader(doc))
	d.UseNumber()
	_ = d.Decode(&m)
	sig, _ := SignBundle(m, bundleKey())
	pretty := `{ "issued_at" : "t",
  "routes": [ {"id": "x", "pattern": "/a"} ], "version": 1, "signature": "` + sig + `" }`
	if _, err := ParseBundle([]byte(pretty), bundleKey()); err != nil {
		t.Fatal(err)
	}
	// Pinned vector: HMAC-SHA256 over {"issued_at":"t","routes":[{"id":"x","pattern":"/a"}],"version":1}.
	canon, _ := CanonicalStrict(m)
	if string(canon) != `{"issued_at":"t","routes":[{"id":"x","pattern":"/a"}],"version":1}` {
		t.Fatal(string(canon))
	}
}

func TestBundleRejectsTamperAndWrongKey(t *testing.T) {
	raw := mkBundle(t, sampleDoc())
	tampered := strings.Replace(string(raw), `"ip_deny"`, `"ip_deny_x"`, 1)
	if _, err := ParseBundle([]byte(tampered), bundleKey()); !errors.Is(err, ErrBundleSignature) {
		t.Fatal(err)
	}
	if _, err := ParseBundle(raw, "lofbk_"+strings.Repeat("B", 43)); !errors.Is(err, ErrBundleSignature) {
		t.Fatal(err)
	}
	// Removing a ban must fail the signature.
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["bans"] = []any{}
	nb, _ := json.Marshal(m)
	if _, err := ParseBundle(nb, bundleKey()); !errors.Is(err, ErrBundleSignature) {
		t.Fatal("ban removal not detected:", err)
	}
	m2 := map[string]any{}
	_ = json.Unmarshal(raw, &m2)
	delete(m2, "signature")
	nb2, _ := json.Marshal(m2)
	if _, err := ParseBundle(nb2, bundleKey()); !errors.Is(err, ErrBundleSignature) {
		t.Fatal("unsigned bundle accepted:", err)
	}
}

func TestBundleRejectsBadKeyFloatsAndGarbage(t *testing.T) {
	for _, k := range []string{"", "lofbk_short", "xxxxx_" + strings.Repeat("A", 43), bundleKey() + "A"} {
		if _, err := ParseBundle([]byte(`{}`), k); !errors.Is(err, ErrBundleKey) {
			t.Fatalf("key %q: %v", k, err)
		}
		if _, err := SignBundle(map[string]any{}, k); err == nil {
			t.Fatalf("sign with key %q", k)
		}
	}
	if _, err := SignBundle(map[string]any{"x": 1.5}, bundleKey()); err == nil {
		t.Fatal("float in bundle signed")
	}
	if _, err := ParseBundle([]byte(`{"version":1.5,"signature":"00"}`), bundleKey()); !errors.Is(err, ErrBundleMalformed) {
		t.Fatal(err)
	}
	for _, g := range []string{"", "null", "[]", "{", `"x"`} {
		if _, err := ParseBundle([]byte(g), bundleKey()); err == nil {
			t.Fatalf("%q accepted", g)
		}
	}
}

func TestMatchPattern(t *testing.T) {
	yes := [][2]string{
		{"/api/transfers/*", "/api/transfers/123"}, {"/api/transfers/*", "/api/transfers/123/"}, {"/api/**", "/api/a/b/c"},
		{"/api/**", "/api"}, {"/**", "/"}, {"/**", "/x/y"}, {"/a/*/c", "/a/b/c"}, {"/api/transfers/*", "/API/Transfers/1"}, {"/api/**", "/api/"},
		{"/files/*.json", "/files/x.json"}, {"/api/transfers/*", "/api/transfers/../transfers/9"}, {"/", "/"}, {"/x", "//x"},
	}
	no := [][2]string{
		{"/api/transfers/*", "/api/transfers"}, {"/api/transfers/*", "/api/transfers/1/2"}, {"/api/transfers/*", "/api/transfers/"},
		{"/a/*/c", "/a/c"}, {"/api/**", "/apix"}, {"/files/*.json", "/files/x.txt"}, {"/api/transfers/*", "/api/transfers/../admin"},
		{"/a/**/z", "/a/z"}, {"/x", "/y"}, {"/a/**/z", "/a/b/c"},
	}
	for _, c := range yes {
		if !MatchPattern(c[0], c[1]) {
			t.Errorf("%s should match %s", c[0], c[1])
		}
	}
	for _, c := range no {
		if MatchPattern(c[0], c[1]) {
			t.Errorf("%s should not match %s", c[0], c[1])
		}
	}
}

func TestFirstMatchingRouteWinsAndMethods(t *testing.T) {
	b := parseSample(t)
	if r := b.Match("POST", "/api/transfers/9"); r == nil || r.ID != "1" {
		t.Fatal(r)
	}
	if r := b.Match("GET", "/api/transfers/9"); r == nil || r.ID != "open" {
		t.Fatal("GET should skip the POST-only route:", r)
	}
	if r := b.Match("GET", "/admin/users"); r == nil || r.ID != "admin" {
		t.Fatal(r)
	}
	if r := b.Match("post", "/api/transfers/../transfers/1"); r == nil || r.ID != "1" {
		t.Fatal("cleaned path not matched:", r)
	}
}

func n64(v int64) *int64 { return &v }

func decide(b *Bundle, r Request) Verdict {
	if r.Method == "" {
		r.Method = "POST"
	}
	if r.Path == "" {
		r.Path = "/api/transfers/1"
	}
	if r.At == 0 {
		r.At = 1_800_000_000
	}
	return b.Decide(r)
}

func TestDecideRuleOrder(t *testing.T) {
	b := parseSample(t)
	pub := "8.8.8.8"
	cases := []struct {
		name string
		r    Request
		want string // decision/rule/reason
	}{
		{"clean, challenge still required", Request{IP: pub}, "challenge/route:1.require_challenge/challenge_required"},
		{"clean with pass", Request{IP: pub, ChallengePassd: true}, "allow/route:1/assess:transfer"},
		{"ip_deny", Request{IP: "198.51.100.7"}, "block/route:1.ip_deny/ip_deny"},
		{"country_deny case-insensitive", Request{IP: pub, Country: "kp"}, "block/route:1.country_deny/country_deny"},
		{"asn_deny", Request{IP: pub, ASN: n64(64500)}, "block/route:1.asn_deny/asn_deny"},
		{"tor cidr", Request{IP: "185.220.101.5"}, "block/route:1.block_tor/tor"},
		{"datacenter cidr", Request{IP: "34.1.2.3"}, "block/route:1.block_datacenter/datacenter"},
		{"ai agent", Request{IP: pub, BotVerdict: "ai_agent"}, "block/route:1.ai_agents/ai_agent_block"},
		{"bot", Request{IP: pub, BotVerdict: "bot"}, "block/route:1.bots/bot_block"},
		{"suspicious asks challenge", Request{IP: pub, BotVerdict: "suspicious", ChallengePassd: true}, "challenge/route:1.bots/bot_challenge"},
		{"verified bot ok", Request{IP: pub, BotVerdict: "verified_bot", ChallengePassd: true}, "allow/route:1/assess:transfer"},
		{"rate per ip", Request{IP: pub, RateIPCount: 4}, "rate_limited/route:1.rate/rate_ip"},
		{"rate at the limit", Request{IP: pub, RateIPCount: 3, ChallengePassd: true}, "allow/route:1/assess:transfer"},
		{"rate per account", Request{IP: pub, AccountRef: "a1", RateAcctCount: 3}, "rate_limited/route:1.rate/rate_account"},
		{"rate per account needs an account", Request{IP: pub, RateAcctCount: 3, ChallengePassd: true}, "allow/route:1/assess:transfer"},
		{"body too large", Request{IP: pub, BodyKB: n64(5)}, "block/route:1.max_body_kb/body_too_large"},
		{"body ok", Request{IP: pub, BodyKB: n64(4), ChallengePassd: true}, "allow/route:1/assess:transfer"},
		{"waf block", Request{IP: pub, WAFHit: "sqli"}, "block/route:1.waf/waf_block"},
		{"waf report on another route", Request{IP: pub, Method: "GET", Path: "/x", WAFHit: "xss"}, "allow/route:open.waf/report:waf"},
		{"ip_deny beats bot", Request{IP: "198.51.100.7", BotVerdict: "bot"}, "block/route:1.ip_deny/ip_deny"},
		{"no route", Request{IP: pub, Method: "DELETE", Path: "/zzz"}, "allow/route:open/ok"},
	}
	for _, c := range cases {
		d := decide(b, c.r)
		if got := d.Decision + "/" + d.Rule + "/" + d.Reason; got != c.want {
			t.Errorf("%s: %s want %s", c.name, got, c.want)
		}
	}
}

func TestDecideBans(t *testing.T) {
	b := parseSample(t)
	pub := "8.8.8.8"
	cases := []struct {
		name string
		r    Request
		want string
	}{
		{"account ban on its route", Request{IP: pub, AccountRef: "acct_bad"}, "block/ban:13/ban_block"},
		{"account ban other route", Request{IP: pub, AccountRef: "acct_bad", Method: "GET", Path: "/x"}, "allow/route:open/ok"},
		{"user agent wildcard", Request{IP: pub, UA: "Mozilla SQLMap/1.7"}, "block/ban:14/ban_block"},
		{"cidr challenge", Request{IP: "100.64.9.9"}, "challenge/ban:12/ban_challenge"},
		{"review ban allows with a note", Request{IP: pub, Country: "ru", Method: "GET", Path: "/x"}, "allow/ban:15/ban_review"},
		{"expired ban ignored", Request{IP: pub, DeviceToken: "dev_x", Method: "GET", Path: "/x"}, "allow/route:open/ok"},
		{"asn ban", Request{IP: pub, ASN: n64(64666)}, "block/ban:18/ban_block"},
		{"indicator", Request{IP: "45.9.9.9"}, "block/indicator/indicator"},
		{"allow list beats a ban", Request{IP: "203.0.113.10", Method: "GET", Path: "/x"}, "allow/route:open/ok"},
	}
	for _, c := range cases {
		d := decide(b, c.r)
		if got := d.Decision + "/" + d.Rule + "/" + d.Reason; got != c.want {
			t.Errorf("%s: %s want %s", c.name, got, c.want)
		}
	}
}

func TestFirstBanInBundleOrderWins(t *testing.T) {
	doc := map[string]any{"version": 1, "routes": []any{}, "bans": []any{
		map[string]any{"id": 1, "kind": "ip", "value": "9.9.9.9", "action": "review"},
		map[string]any{"id": 2, "kind": "cidr", "value": "9.9.9.0/24", "action": "block"},
		map[string]any{"id": 3, "kind": "ip", "value": "9.9.9.9", "action": "challenge"},
	}}
	b, _ := ParseBundle(mkBundle(t, doc), bundleKey())
	if d := b.Decide(Request{Method: "GET", Path: "/", IP: "9.9.9.9"}); d.Decision != "block" || d.Rule != "ban:2" {
		t.Fatalf("%+v", d)
	}
}

func TestAdminRouteIPAllowAndHours(t *testing.T) {
	b := parseSample(t)
	lagos := func(h, m int) int64 {
		loc, _ := time.LoadLocation("Africa/Lagos")
		return time.Date(2026, 12, 21, h, m, 0, 0, loc).Unix()
	}
	r := Request{Method: "GET", Path: "/admin/users", IP: "192.0.2.4", At: lagos(9, 0)}
	if d := b.Decide(r); d.Reason != "ok" {
		t.Fatalf("%+v", d)
	}
	r.IP = "8.8.8.8"
	if d := b.Decide(r); d.Reason != "ip_not_allowed" {
		t.Fatalf("%+v", d)
	}
	r.IP = "192.0.2.4"
	r.At = lagos(21, 30)
	if d := b.Decide(r); d.Reason != "outside_hours" {
		t.Fatalf("%+v", d)
	}
	r.At = lagos(19, 59)
	if d := b.Decide(r); d.Decision != "allow" {
		t.Fatalf("last minute inside: %+v", d)
	}
	r.At = lagos(20, 0)
	if d := b.Decide(r); d.Reason != "outside_hours" {
		t.Fatalf("the end of a window is exclusive, as on the server: %+v", d)
	}
}

func TestHoursWrapAndBadRules(t *testing.T) {
	h := &HoursRule{TZ: "UTC", Allow: [][]string{{"22:00", "06:00"}}}
	if !h.compile() {
		t.Fatal("compile")
	}
	at := func(hh int) time.Time { return time.Date(2026, 1, 1, hh, 0, 0, 0, time.UTC) }
	if !h.allows(at(23)) || !h.allows(at(3)) || h.allows(at(12)) {
		t.Fatal("wrap-around hours")
	}
	if mars := (&HoursRule{TZ: "Mars/Base", Allow: [][]string{{"01:00", "02:00"}}}); !mars.compile() || !mars.allows(at(1)) {
		t.Fatal("an unknown zone falls back to UTC, as the server does")
	}
	for _, bad := range []*HoursRule{{Allow: [][]string{{"25:00", "26:00"}}}, {Allow: [][]string{{"1:00", "2:00"}}}, {Allow: nil}, {Allow: [][]string{{"01:00"}}}} {
		if bad.compile() {
			t.Fatalf("%+v compiled", bad)
		}
	}
}

func TestReportModeRouteNeverEnforces(t *testing.T) {
	doc := map[string]any{"version": 1, "routes": []any{
		map[string]any{"id": 5, "pattern": "/r/**", "mode": "report", "rules": map[string]any{"ip_deny": []any{"8.8.8.0/24"}, "require_challenge": true}},
	}}
	b, err := ParseBundle(mkBundle(t, doc), bundleKey())
	if err != nil {
		t.Fatal(err)
	}
	if d := b.Decide(Request{Method: "GET", Path: "/r/x", IP: "8.8.8.8"}); d.Decision != "allow" || d.Rule != "route:5.ip_deny" || d.Reason != "report:ip_deny" {
		t.Fatalf("%+v", d)
	}
}

func TestMemoryRateLimiterSlidingWindowAndBound(t *testing.T) {
	l := NewMemoryRateLimiter(50)
	now := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return now }
	for i := 0; i < 10; i++ {
		if ok, _ := l.Allow("k", 10, time.Minute); !ok {
			t.Fatal(i)
		}
	}
	if ok, ra := l.Allow("k", 10, time.Minute); ok || ra <= 0 {
		t.Fatal("11th hit allowed")
	}
	// Right after the window rolls, the previous window still weighs almost fully: no instant double burst.
	now = now.Add(61 * time.Second)
	allowed := 0
	for i := 0; i < 20; i++ {
		if ok, _ := l.Allow("k", 10, time.Minute); ok {
			allowed++
		}
	}
	if allowed > 2 {
		t.Fatalf("burst at the window edge let %d through", allowed)
	}
	for i := 0; i < 500; i++ {
		l.Allow("rot-"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+string(rune('a'+i/26)), 5, time.Minute)
	}
	if len(l.m) > 50 {
		t.Fatalf("limiter grew to %d keys (cap 50)", len(l.m))
	}
	if ok, _ := l.Allow("z", 0, time.Minute); !ok {
		t.Fatal("limit 0 means off")
	}
}

func TestBundleClientCachesRevalidatesAndFailsOpen(t *testing.T) {
	raw := mkBundle(t, sampleDoc())
	var fetches, notMods int32
	var fail atomic.Bool
	now := time.Unix(1_800_000_000, 0)
	c := &BundleClient{Key: bundleKey(), Now: func() time.Time { return now }, Fetch: func(ctx context.Context, etag string) ([]byte, string, bool, error) {
		atomic.AddInt32(&fetches, 1)
		if fail.Load() {
			return nil, "", false, errors.New("down")
		}
		if etag == `"v7"` {
			atomic.AddInt32(&notMods, 1)
			return nil, etag, true, nil
		}
		return raw, `"v7"`, false, nil
	}}
	ctx := context.Background()
	b1, err := c.Get(ctx)
	if err != nil || b1 == nil || b1.Version != 7 {
		t.Fatal(err)
	}
	if _, err := c.Get(ctx); err != nil || fetches != 1 {
		t.Fatal("cache miss inside the ttl", fetches)
	}
	now = now.Add(61 * time.Second)
	if b, err := c.Get(ctx); err != nil || b != b1 || notMods != 1 {
		t.Fatal("ETag revalidation not used", err, notMods)
	}
	now = now.Add(61 * time.Second)
	fail.Store(true)
	b, err := c.Get(ctx)
	if err == nil || b != b1 {
		t.Fatal("must serve the last good bundle with the error:", b, err)
	}
	before := fetches
	if _, err := c.Get(ctx); err == nil || fetches != before {
		t.Fatal("retry storm: fetched again inside RetryAfter")
	}
	now = now.Add(10 * time.Second)
	fail.Store(false)
	if b, err := c.Get(ctx); err != nil || b == nil {
		t.Fatal(err)
	}
}

func TestBundleClientRefusesBadSignatureAndRollback(t *testing.T) {
	good := mkBundle(t, sampleDoc())
	older := sampleDoc()
	older["version"] = 3
	oldRaw := mkBundle(t, older)
	body := good
	now := time.Unix(1_800_000_000, 0)
	c := &BundleClient{Key: bundleKey(), Now: func() time.Time { return now }, RetryAfter: time.Millisecond,
		Fetch: func(context.Context, string) ([]byte, string, bool, error) { return body, "", false, nil }}
	b, err := c.Get(context.Background())
	if err != nil || b.Version != 7 {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	body = oldRaw // a replayed, correctly signed but older bundle
	if b2, err := c.Get(context.Background()); !errors.Is(err, ErrBundleRollback) || b2 != b {
		t.Fatal("rollback accepted", err)
	}
	now = now.Add(2 * time.Minute)
	body = []byte(strings.Replace(string(good), "block_tor", "block_xxx", 1))
	if b2, err := c.Get(context.Background()); !errors.Is(err, ErrBundleSignature) || b2 != b {
		t.Fatal("tampered bundle accepted", err)
	}
}

func TestBundleClientNeverFetchedAndMaxStale(t *testing.T) {
	c := &BundleClient{Key: bundleKey(), Fetch: func(context.Context, string) ([]byte, string, bool, error) {
		return nil, "", false, errors.New("nope")
	}}
	if b, err := c.Get(context.Background()); b != nil || err == nil {
		t.Fatal("expected nil bundle and an error")
	}
	raw := mkBundle(t, sampleDoc())
	now := time.Unix(1_800_000_000, 0)
	var down atomic.Bool
	c2 := &BundleClient{Key: bundleKey(), MaxStale: time.Hour, RetryAfter: time.Millisecond, Now: func() time.Time { return now },
		Fetch: func(context.Context, string) ([]byte, string, bool, error) {
			if down.Load() {
				return nil, "", false, errors.New("down")
			}
			return raw, "", false, nil
		}}
	_, _ = c2.Get(context.Background())
	down.Store(true)
	now = now.Add(2 * time.Hour)
	if b, _ := c2.Get(context.Background()); b != nil {
		t.Fatal("bundle older than MaxStale kept")
	}
	if _, err := (&BundleClient{Key: bundleKey()}).Get(context.Background()); err == nil {
		t.Fatal("no fetcher must error")
	}
}
