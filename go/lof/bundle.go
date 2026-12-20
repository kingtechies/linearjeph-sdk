package lof

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Policy bundle (CONTRACT-v2 §O, §P, §R): the signed document the dashboard publishes at net/policy-bundle. The SDK
// verifies the signature, then evaluates routes locally in microseconds.
//
//	signature = hex(HMAC-SHA256(bundle_key_bytes, canonical(bundle without "signature")))
//
// canonical = keys sorted recursively, "," and ":" without spaces, UTF-8, integers only.

// BundleKeyPrefix is the start of every bundle key ("lofbk_" + 43 base64url characters).
const BundleKeyPrefix = "lofbk_"

// Policy decisions a guard returns. The HTTP mapping (§R): allow, challenge 401 + "LOF-Challenge: required", block 403,
// rate_limited 429 + Retry-After, tarpit delay then 403.
type Action string

const (
	ActionAllow       Action = "allow"
	ActionChallenge   Action = "challenge"
	ActionBlock       Action = "block"
	ActionRateLimited Action = "rate_limited"
	ActionTarpit      Action = "tarpit"
)

// Bundle errors.
var (
	ErrBundleKey       = errors.New("lof: bundle key must be lofbk_ followed by 43 base64url characters")
	ErrBundleSignature = errors.New("lof: bundle signature does not match")
	ErrBundleMalformed = errors.New("lof: malformed policy bundle")
	ErrBundleRollback  = errors.New("lof: bundle version is older than one already accepted")
)

// RateRule is the "rate" rule of a route: per_ip and per_account requests per window_s seconds (0 = off).
type RateRule struct {
	PerIP      int   `json:"per_ip"`
	PerAccount int   `json:"per_account"`
	WindowS    int64 `json:"window_s"`
}

// HoursRule is the "hours" rule: requests are allowed only inside one of the [from, to] "HH:MM" ranges in tz. A range
// whose end is before its start wraps past midnight.
type HoursRule struct {
	TZ    string     `json:"tz"`
	Allow [][]string `json:"allow"`
	loc   *time.Location
	spans [][2]int
}

// RouteRules are the per-endpoint rules in the order they are applied.
type RouteRules struct {
	IPAllow          []string   `json:"ip_allow"`
	IPDeny           []string   `json:"ip_deny"`
	CountryAllow     []string   `json:"country_allow"`
	CountryDeny      []string   `json:"country_deny"`
	ASNDeny          []int64    `json:"asn_deny"`
	BlockTor         bool       `json:"block_tor"`
	BlockDatacenter  bool       `json:"block_datacenter"`
	AIAgents         string     `json:"ai_agents"` // allow | challenge | block
	Bots             string     `json:"bots"`      // allow_verified | challenge | block
	Rate             *RateRule  `json:"rate"`
	RequireChallenge bool       `json:"require_challenge"`
	MaxBodyKB        int64      `json:"max_body_kb"`
	Hours            *HoursRule `json:"hours"`
	AssessEvent      any        `json:"assess_event"` // event name, or an object merged into the assess request
	WAF              string     `json:"waf"`          // off | report | block

	ipAllow, ipDeny []netip.Prefix
}

// Route is one entry of the bundle's routes, tried in order; the first whose pattern and methods match wins.
type Route struct {
	ID      string
	Pattern string
	Methods []string
	Rules   RouteRules
	// Mode is "enforce" (default) or "report": a report route never enforces, it only leaves a note.
	Mode string
	// Money marks a route the money kill switch (lockdown.money) shuts.
	Money bool

	segs []string
	// hasMaxBody is true when the rules carry a non-null max_body_kb (0 is then a real limit).
	hasMaxBody bool
}

// Ban is one entry of the ban center (§P) as shipped in the bundle.
type Ban struct {
	ID        string
	Kind      string // ip cidr country asn device account identifier user_agent ja3 ja4 indicator
	Value     string
	Action    string    // block challenge step_up review
	RouteIDs  []string  // empty = the whole app; the bundle's scope is "app", null, or {"routes": [ids]}
	ExpiresAt time.Time // zero = permanent
	Source    string
	Reason    string

	prefix netip.Prefix
}

// Intel is the optional network intelligence shipped with the bundle.
type Intel struct {
	TorCIDRs        []string
	DatacenterCIDRs []string // the "datacenter_cidrs_compact" list
	Indicators      []Ban    // ip / cidr indicators, treated as bans (default action block)
	tor, dc         []netip.Prefix
}

// Bundle is a verified policy bundle ready to evaluate.
type Bundle struct {
	Version  int64
	IssuedAt string
	Routes   []Route
	Bans     []Ban
	Allow    []string // never-ban list: IPs and CIDRs (staff, partners)
	// AllowEntries is the allow list as the server ships it: [{kind, value, expires_at}], any ban kind.
	AllowEntries []AllowEntry
	Intel        Intel
	// Lockdown, VPatch and AIAgentUAs are the top-level sections the server adds (§O steps 3-4).
	Lockdown   Lockdown
	VPatch     VPatch
	AIAgentUAs []string
	// Warnings lists rules that were ignored because they could not be understood (bad CIDR, bad time zone ...).
	Warnings []string

	allow []netip.Prefix
}

// AllowEntry is one allow-list entry. The allow list always wins over a ban.
type AllowEntry struct {
	Kind      string
	Value     string
	ExpiresAt time.Time // zero = permanent
}

// Maintenance is lockdown.maintenance: everything is blocked except allow_ips and allow_paths.
type Maintenance struct {
	Active     bool
	AllowIPs   []string
	AllowPaths []string
	allowIPs   []netip.Prefix
}

// Lockdown is the bundle's lockdown section.
type Lockdown struct {
	Maintenance Maintenance
	MoneyActive bool
}

// VPatchRule is one virtual patch: a path glob (and optional methods) of a known exploit.
type VPatchRule struct {
	ID      string
	Path    string
	Methods []string
}

// VPatch is the virtual-patch section: Mode is off, report or block.
type VPatch struct {
	Mode  string
	Rules []VPatchRule
}

// ParseBundle verifies the signature of raw with key and returns the compiled bundle. The signature is checked on the
// canonical form before anything else is trusted.
func ParseBundle(raw []byte, key string) (*Bundle, error) {
	if !strings.HasPrefix(key, BundleKeyPrefix) || len(key) != len(BundleKeyPrefix)+43 {
		return nil, ErrBundleKey
	}
	if len(raw) > 8<<20 {
		return nil, ErrBundleMalformed
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, ErrBundleMalformed
	}
	sig, _ := m["signature"].(string)
	delete(m, "signature")
	canon, err := CanonicalStrict(m)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBundleMalformed, err)
	}
	mc := hmac.New(sha256.New, []byte(key))
	mc.Write(canon)
	want := mc.Sum(nil)
	got, err := hex.DecodeString(sig)
	if err != nil || !hmac.Equal(got, want) {
		return nil, ErrBundleSignature
	}
	return compileBundle(m)
}

// SignBundle returns the hex signature for a bundle document (a decoded map without "signature"). The dashboard does
// this server side; the SDK has it for tests and for mirrors you run yourself.
func SignBundle(bundle map[string]any, key string) (string, error) {
	if !strings.HasPrefix(key, BundleKeyPrefix) || len(key) != len(BundleKeyPrefix)+43 {
		return "", ErrBundleKey
	}
	cp := make(map[string]any, len(bundle))
	for k, v := range bundle {
		if k != "signature" {
			cp[k] = v
		}
	}
	canon, err := CanonicalStrict(cp)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, []byte(key))
	m.Write(canon)
	return hex.EncodeToString(m.Sum(nil)), nil
}

func asStrings(v any) []string {
	switch x := v.(type) {
	case string:
		return strings.FieldsFunc(x, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' })
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func asInt(v any) (int64, bool) {
	switch x := v.(type) {
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	case float64:
		return int64(x), x == float64(int64(x))
	case string:
		n, err := strconv.ParseInt(x, 10, 64)
		return n, err == nil
	}
	return 0, false
}

func asAny(v any) []any {
	l, _ := v.([]any)
	return l
}

func idString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	}
	return ""
}

func parsePrefixes(list []string, what string, warn *[]string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			continue
		}
		*warn = append(*warn, what+": ignored bad address "+safeAlg(s))
	}
	return out
}

func parseTime(v any) time.Time {
	switch x := v.(type) {
	case string:
		if t, err := time.Parse(time.RFC3339, x); err == nil {
			return t
		}
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return time.Unix(n, 0)
		}
	}
	return time.Time{}
}

func parseBan(m map[string]any, warn *[]string) (Ban, bool) {
	b := Ban{ID: idString(m["id"]), Source: idString(m["source"])}
	b.Kind, _ = m["kind"].(string)
	if b.Kind == "" {
		b.Kind, _ = m["type"].(string)
	}
	b.Value, _ = m["value"].(string)
	b.Action, _ = m["action"].(string)
	b.Reason, _ = m["reason"].(string)
	if b.Action == "" {
		b.Action = "block"
	}
	switch b.Action {
	case "block", "challenge", "step_up", "review":
	default:
		*warn = append(*warn, "ban: unknown action ignored")
		return b, false
	}
	b.RouteIDs = asStrings(m["route_ids"])
	if sc, ok := m["scope"].(map[string]any); ok {
		for _, e := range asAny(sc["routes"]) {
			if s := idString(e); s != "" {
				b.RouteIDs = append(b.RouteIDs, s)
			}
		}
	} else if sc, ok := m["scope"].([]any); ok {
		for _, e := range sc {
			if s := idString(e); s != "" {
				b.RouteIDs = append(b.RouteIDs, s)
			}
		}
	}
	if ids, ok := m["route_ids"].([]any); ok {
		b.RouteIDs = nil
		for _, e := range ids {
			if s := idString(e); s != "" {
				b.RouteIDs = append(b.RouteIDs, s)
			}
		}
	}
	b.ExpiresAt = parseTime(m["expires_at"])
	if b.Kind == "ip" || b.Kind == "cidr" || b.Kind == "indicator" {
		ps := parsePrefixes([]string{b.Value}, "ban", warn)
		if len(ps) == 0 {
			if b.Kind == "indicator" {
				return b, true // domain/hash indicators are kept but never match a request address
			}
			return b, false
		}
		b.prefix = ps[0]
	}
	if b.Kind == "" || b.Value == "" {
		return b, false
	}
	return b, true
}

func compileBundle(m map[string]any) (*Bundle, error) {
	b := &Bundle{}
	v, ok := asInt(m["version"])
	if !ok {
		return nil, ErrBundleMalformed
	}
	b.Version = v
	switch x := m["issued_at"].(type) {
	case string:
		b.IssuedAt = x
	case json.Number:
		b.IssuedAt = x.String()
	}
	b.Allow = asStrings(m["allow"])
	if al, ok := m["allow"].([]any); ok {
		for _, x := range al {
			am, ok := x.(map[string]any)
			if !ok {
				continue
			}
			e := AllowEntry{ExpiresAt: parseTime(am["expires_at"])}
			e.Kind, _ = am["kind"].(string)
			e.Value, _ = am["value"].(string)
			b.AllowEntries = append(b.AllowEntries, e)
			if (e.Kind == "ip" || e.Kind == "cidr") && e.ExpiresAt.IsZero() {
				b.Allow = append(b.Allow, e.Value)
			}
		}
	}
	b.allow = parsePrefixes(b.Allow, "allow", &b.Warnings)
	if routes, ok := m["routes"].([]any); ok {
		for i, r := range routes {
			rm, ok := r.(map[string]any)
			if !ok {
				return nil, ErrBundleMalformed
			}
			rt := Route{ID: idString(rm["id"])}
			if rt.ID == "" {
				rt.ID = "r" + strconv.Itoa(i)
			}
			rt.Pattern, _ = rm["pattern"].(string)
			if rt.Pattern == "" || !strings.HasPrefix(rt.Pattern, "/") {
				return nil, fmt.Errorf("%w: route %d has no pattern", ErrBundleMalformed, i)
			}
			rt.segs = splitPath(rt.Pattern)
			rt.Mode, _ = rm["mode"].(string)
			rt.Money, _ = rm["money"].(bool)
			for _, mth := range asStrings(rm["methods"]) {
				rt.Methods = append(rt.Methods, strings.ToUpper(mth))
			}
			if rules, ok := rm["rules"].(map[string]any); ok {
				raw, _ := json.Marshal(rules)
				d := json.NewDecoder(bytes.NewReader(raw))
				if err := d.Decode(&rt.Rules); err != nil {
					return nil, fmt.Errorf("%w: route %d rules: %v", ErrBundleMalformed, i, err)
				}
				if v, ok := rules["max_body_kb"]; ok && v != nil {
					rt.hasMaxBody = true
				}
				rt.Rules.ipAllow = parsePrefixes(rt.Rules.IPAllow, "ip_allow", &b.Warnings)
				rt.Rules.ipDeny = parsePrefixes(rt.Rules.IPDeny, "ip_deny", &b.Warnings)
				for j, c := range rt.Rules.CountryAllow {
					rt.Rules.CountryAllow[j] = strings.ToUpper(c)
				}
				for j, c := range rt.Rules.CountryDeny {
					rt.Rules.CountryDeny[j] = strings.ToUpper(c)
				}
				if h := rt.Rules.Hours; h != nil {
					if !h.compile() {
						b.Warnings = append(b.Warnings, "hours: ignored bad rule on "+rt.Pattern)
						rt.Rules.Hours = nil
					}
				}
			}
			b.Routes = append(b.Routes, rt)
		}
	}
	if lk, ok := m["lockdown"].(map[string]any); ok {
		if mt, ok := lk["maintenance"].(map[string]any); ok {
			b.Lockdown.Maintenance.Active, _ = mt["active"].(bool)
			b.Lockdown.Maintenance.AllowIPs = asStrings(mt["allow_ips"])
			b.Lockdown.Maintenance.AllowPaths = asStrings(mt["allow_paths"])
			b.Lockdown.Maintenance.allowIPs = parsePrefixes(b.Lockdown.Maintenance.AllowIPs, "maintenance.allow_ips", &b.Warnings)
		}
		if mo, ok := lk["money"].(map[string]any); ok {
			b.Lockdown.MoneyActive, _ = mo["active"].(bool)
		}
	}
	if vp, ok := m["vpatch"].(map[string]any); ok {
		b.VPatch.Mode, _ = vp["mode"].(string)
		if rs, ok := vp["rules"].([]any); ok {
			for _, x := range rs {
				if rm, ok := x.(map[string]any); ok {
					r := VPatchRule{ID: idString(rm["id"]), Methods: nil}
					r.Path, _ = rm["path"].(string)
					for _, mth := range asStrings(rm["methods"]) {
						r.Methods = append(r.Methods, strings.ToUpper(mth))
					}
					b.VPatch.Rules = append(b.VPatch.Rules, r)
				}
			}
		}
	}
	b.AIAgentUAs = asStrings(m["ai_agent_uas"])
	if bans, ok := m["bans"].([]any); ok {
		for _, x := range bans {
			if bm, ok := x.(map[string]any); ok {
				if ban, ok := parseBan(bm, &b.Warnings); ok {
					b.Bans = append(b.Bans, ban)
				}
			}
		}
	}
	if in, ok := m["intel"].(map[string]any); ok {
		b.Intel.TorCIDRs = asStrings(in["tor_cidrs"])
		b.Intel.DatacenterCIDRs = asStrings(in["datacenter_cidrs_compact"])
		b.Intel.tor = parsePrefixes(b.Intel.TorCIDRs, "tor_cidrs", &b.Warnings)
		b.Intel.dc = parsePrefixes(b.Intel.DatacenterCIDRs, "datacenter_cidrs_compact", &b.Warnings)
		if inds, ok := in["indicators"].([]any); ok {
			for _, x := range inds {
				if im, ok := x.(map[string]any); ok {
					if ind, ok := parseBan(im, &b.Warnings); ok && ind.prefix.IsValid() {
						b.Intel.Indicators = append(b.Intel.Indicators, ind)
					}
				}
			}
		}
	}
	return b, nil
}

func (h *HoursRule) compile() bool {
	tz := h.TZ
	if tz == "" {
		tz = "UTC"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		loc = time.UTC // the server falls back to UTC for an unknown zone
	}
	if len(h.Allow) == 0 {
		return false
	}
	h.loc = loc
	h.spans = nil
	for _, r := range h.Allow {
		if len(r) != 2 {
			return false
		}
		a, ok1 := parseHM(r[0])
		b, ok2 := parseHM(r[1])
		if !ok1 || !ok2 {
			return false
		}
		h.spans = append(h.spans, [2]int{a, b})
	}
	return true
}

func parseHM(s string) (int, bool) {
	if len(s) != 5 || s[2] != ':' {
		return 0, false
	}
	hh, e1 := strconv.Atoi(s[:2])
	mm, e2 := strconv.Atoi(s[3:])
	if e1 != nil || e2 != nil || hh < 0 || hh > 24 || mm < 0 || mm > 59 || (hh == 24 && mm != 0) {
		return 0, false
	}
	return hh*60 + mm, true
}

func (h *HoursRule) allows(t time.Time) bool { return h.allowsAt(t.Unix()) }

// ---- route matching ----------------------------------------------------------------------------------------------

func splitPath(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

// CleanPath normalises a request path for matching: it resolves "." and ".." and repeated slashes so
// "/api/transfers/../admin" is judged as "/api/admin", and removes a trailing slash.
func CleanPath(p string) string {
	if p == "" {
		return "/"
	}
	return path.Clean("/" + p)
}

// MatchPattern reports whether the request path matches a route pattern, exactly as the server evaluates it (see
// GlobMatch): "*" is one path segment, a final "**" is the rest of the path (zero or more segments), matching is case
// insensitive, empty and "." segments are ignored and ".." is resolved in the request path.
func MatchPattern(pattern, requestPath string) bool { return GlobMatch(pattern, requestPath) }

// HasMaxBody reports whether the route's rules carry max_body_kb (0 is then a real limit).
func (r *Route) HasMaxBody() bool { return r.hasMaxBody }

// Match returns the first route whose pattern and methods match, or nil.
func (b *Bundle) Match(method, requestPath string) *Route {
	method = strings.ToUpper(method)
	for i := range b.Routes {
		r := &b.Routes[i]
		if len(r.Methods) > 0 {
			ok := false
			for _, m := range r.Methods {
				if m == method || m == "*" {
					ok = true
				}
			}
			if !ok {
				continue
			}
		}
		if GlobMatch(r.Pattern, requestPath) {
			return r
		}
	}
	return nil
}

// ---- evaluation helpers -------------------------------------------------------------------------------------------

// RateLimiter counts requests. Allow records one hit for key and says whether it is still within limit per window; when
// not, retryAfter is how long until it will be.
type RateLimiter interface {
	Allow(key string, limit int, window time.Duration) (ok bool, retryAfter time.Duration)
}

func contains(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func inList(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func wildcardMatch(pattern, s string) bool {
	pattern, s = strings.ToLower(pattern), strings.ToLower(s)
	if !strings.Contains(pattern, "*") {
		return pattern == s
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i := 1; i < len(parts); i++ {
		if i == len(parts)-1 {
			return strings.HasSuffix(s, parts[i])
		}
		j := strings.Index(s, parts[i])
		if j < 0 {
			return false
		}
		s = s[j+len(parts[i]):]
	}
	return true
}

// ---- rate limiter --------------------------------------------------------------------------------------------------

// MemoryRateLimiter is a sliding-window-counter limiter held in memory (two adjacent fixed windows weighted by overlap,
// so a burst at a window edge cannot double the limit). It is bounded: at MaxKeys it evicts expired and then arbitrary
// entries, so an attacker rotating keys cannot grow it without limit.
type MemoryRateLimiter struct {
	mu      sync.Mutex
	m       map[string]*rateEntry
	MaxKeys int
	now     func() time.Time
}

type rateEntry struct {
	start     time.Time
	cur, prev int
	window    time.Duration
}

// NewMemoryRateLimiter returns a limiter holding at most maxKeys counters (default 100000).
func NewMemoryRateLimiter(maxKeys int) *MemoryRateLimiter {
	if maxKeys <= 0 {
		maxKeys = 100000
	}
	return &MemoryRateLimiter{m: map[string]*rateEntry{}, MaxKeys: maxKeys, now: time.Now}
}

// Allow implements RateLimiter.
func (l *MemoryRateLimiter) Allow(key string, limit int, window time.Duration) (bool, time.Duration) {
	if limit <= 0 {
		return true, 0
	}
	if window <= 0 {
		window = time.Minute
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e := l.m[key]
	if e == nil {
		if len(l.m) >= l.MaxKeys {
			l.evict(now)
		}
		e = &rateEntry{start: now, window: window}
		l.m[key] = e
	}
	if el := now.Sub(e.start); el >= window {
		if el >= 2*window {
			e.prev = 0
		} else {
			e.prev = e.cur
		}
		e.cur = 0
		e.start = e.start.Add(window * time.Duration(el/window))
		e.window = window
	}
	frac := float64(now.Sub(e.start)) / float64(window)
	est := float64(e.prev)*(1-frac) + float64(e.cur)
	if est+1 > float64(limit) {
		// Time until the weighted estimate drops enough: at most the rest of the window.
		return false, e.start.Add(window).Sub(now) + time.Millisecond
	}
	e.cur++
	return true, 0
}

func (l *MemoryRateLimiter) evict(now time.Time) {
	for k, e := range l.m {
		if now.Sub(e.start) >= 2*e.window {
			delete(l.m, k)
		}
	}
	for k := range l.m {
		if len(l.m) < l.MaxKeys-l.MaxKeys/10 {
			break
		}
		delete(l.m, k)
	}
}

// ---- bundle client -------------------------------------------------------------------------------------------------

// BundleFetcher downloads the raw bundle. etag is the ETag of the cached copy ("" when none); when the server answers
// 304 the fetcher returns notModified = true. products.Lof.PolicyBundle matches this shape.
type BundleFetcher func(ctx context.Context, etag string) (body []byte, newETag string, notModified bool, err error)

// BundleClient keeps a verified bundle fresh: it refetches when the copy is older than TTL (default 60 s) with
// If-None-Match, verifies the signature, refuses a version older than the one it already holds (a replayed old bundle
// could remove bans), and on any fetch error keeps serving the last good copy. After a failure it waits RetryAfter
// (default 5 s) before trying again, so an outage does not turn every request into a fetch.
type BundleClient struct {
	Fetch      BundleFetcher
	Key        string
	TTL        time.Duration
	RetryAfter time.Duration
	// MaxStale drops the cached bundle when it could not be refreshed for this long (0 = keep forever).
	MaxStale time.Duration
	Now      func() time.Time

	mu       sync.Mutex
	cur      *Bundle
	etag     string
	fetched  time.Time
	failedAt time.Time
	lastErr  error
}

func (c *BundleClient) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Get returns the current bundle. When a refresh fails it returns the last good bundle together with the error (nil
// bundle if there never was one); a caller that fails open uses the bundle when it is not nil and otherwise allows.
func (c *BundleClient) Get(ctx context.Context) (*Bundle, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ttl := c.TTL
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	retry := c.RetryAfter
	if retry <= 0 {
		retry = 5 * time.Second
	}
	now := c.now()
	if c.cur != nil && now.Sub(c.fetched) < ttl {
		return c.cur, nil
	}
	if !c.failedAt.IsZero() && now.Sub(c.failedAt) < retry {
		return c.staleLocked(now), c.lastErr
	}
	fail := func(err error) (*Bundle, error) {
		c.failedAt, c.lastErr = now, err
		return c.staleLocked(now), err
	}
	if c.Fetch == nil {
		return fail(errors.New("lof: BundleClient.Fetch is not set"))
	}
	body, etag, notMod, err := c.Fetch(ctx, c.etag)
	if err != nil {
		return fail(err)
	}
	if notMod {
		if c.cur == nil {
			return fail(errors.New("lof: 304 without a cached bundle"))
		}
		c.fetched, c.failedAt, c.lastErr = now, time.Time{}, nil
		return c.cur, nil
	}
	nb, err := ParseBundle(body, c.Key)
	if err != nil {
		return fail(err)
	}
	if c.cur != nil && nb.Version < c.cur.Version {
		return fail(ErrBundleRollback)
	}
	c.cur, c.etag, c.fetched, c.failedAt, c.lastErr = nb, etag, now, time.Time{}, nil
	return nb, nil
}

func (c *BundleClient) staleLocked(now time.Time) *Bundle {
	if c.cur != nil && c.MaxStale > 0 && now.Sub(c.fetched) > c.MaxStale {
		c.cur, c.etag = nil, ""
	}
	return c.cur
}
