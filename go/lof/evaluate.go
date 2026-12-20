package lof

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // hours rules name IANA zones; embed them so a minimal container still resolves them
)

// Reference evaluation (CONTRACT-v2 §O, §P, §R). Decide is the Go twin of apps/api-core/lofwall/evaluate.py and must
// agree with docs/lof/vectors-v2-firewall.json case for case. Order, first decisive step wins:
//
//  1. match the route (first in bundle order whose glob and methods match)
//  2. bans, unless allow-listed (the allow list always beats a ban); then threat-intel indicators
//  3. maintenance lockdown (allow list, allow_ips and allow_paths pass)
//  4. virtual patches (off | report | block)
//  5. money kill switch (routes flagged money; the allow list does not bypass it)
//  6. route rules: ip_deny, ip_allow, country_deny, country_allow, asn_deny, block_tor, block_datacenter, ai_agents,
//     bots, rate, hours, max_body_kb, waf, require_challenge, assess_event
//
// A route with mode "report" never enforces: the first violation is returned as allow with reason "report:<code>".

// Request is the request as the evaluator sees it. Missing fields are empty or zero.
type Request struct {
	Method, Path   string
	IP             string
	Country        string
	ASN            *int64 // nil = unknown
	UA             string
	AccountRef     string
	DeviceToken    string
	JA3, JA4       string
	BodyKB         *int64 // nil = unknown
	At             int64  // unix seconds
	BotVerdict     string // human | likely_human | suspicious | bot | ai_agent | verified_bot
	RateIPCount    int64  // requests in the route's window including this one
	RateAcctCount  int64
	WAFHit         string // id of the WAF rule that fired, "" for none
	ChallengePassd bool
}

// Verdict is the machine-readable outcome. Decision is allow | challenge | block | rate_limited. Rule says where the
// decision came from ("ban:12", "route:7.country_deny", "lockdown.money", "vpatch:CVE-...", "indicator", "route:7") and
// is "" when there is none. Reason is a stable code with no interpolated text.
type Verdict struct {
	Decision string
	Rule     string
	Reason   string
}

func numOf(v any) (int64, bool) {
	switch x := v.(type) {
	case bool:
		return 0, false
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n, true
		}
		if f, err := x.Float64(); err == nil {
			return int64(f), true
		}
	case float64:
		return int64(x), true
	case int:
		return int64(x), true
	case int64:
		return x, true
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n, err == nil
	}
	return 0, false
}

func strOf(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		if x {
			return "True"
		}
		return "False"
	}
	return ""
}

// RequestFromMap builds a Request from a decoded JSON object using the contract field names (method, path, ip, country,
// asn, ua, account_ref, device_token, ja3, ja4, body_kb, at, bot_verdict, rate_ip_count, rate_account_count, waf_hit,
// challenge_passed).
func RequestFromMap(m map[string]any) Request {
	r := Request{
		Method: strOf(m["method"]), Path: strOf(m["path"]), IP: strOf(m["ip"]), Country: strOf(m["country"]),
		UA: strOf(m["ua"]), AccountRef: strOf(m["account_ref"]), DeviceToken: strOf(m["device_token"]),
		JA3: strOf(m["ja3"]), JA4: strOf(m["ja4"]), BotVerdict: strOf(m["bot_verdict"]), WAFHit: strOf(m["waf_hit"]),
	}
	if n, ok := numOf(m["asn"]); ok {
		r.ASN = &n
	}
	if n, ok := numOf(m["body_kb"]); ok {
		r.BodyKB = &n
	}
	r.At, _ = numOf(m["at"])
	r.RateIPCount, _ = numOf(m["rate_ip_count"])
	r.RateAcctCount, _ = numOf(m["rate_account_count"])
	r.ChallengePassd, _ = m["challenge_passed"].(bool)
	return r
}

// ---- path and glob ---------------------------------------------------------------------------------------------------

func splitGlobPath(p string, resolve bool) []string {
	for _, ch := range []string{"?", "#"} {
		if i := strings.Index(p, ch); i >= 0 {
			p = p[:i]
		}
	}
	if resolve { // a request path: undo percent-encoding once so "%2e%2e" cannot hide a ".." segment
		if u, err := url.PathUnescape(p); err == nil {
			p = u
		}
		p = strings.ReplaceAll(p, "\\", "/")
	}
	var out []string
	for _, seg := range strings.Split(p, "/") {
		switch {
		case seg == "" || seg == ".":
		case seg == ".." && resolve:
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, strings.ToLower(seg))
		}
	}
	return out
}

// segGlob matches one segment: "*" alone is any non-empty segment, "*" among other characters ("*.png") is any run of
// characters inside the segment, anything else is literal.
func segGlob(pat, seg string) bool {
	if pat == "*" {
		return seg != ""
	}
	if !strings.Contains(pat, "*") {
		return pat == seg
	}
	return WildMatch(pat, seg)
}

// GlobMatch is the route glob: "*" is exactly one path segment, "**" (last segment only) is the rest of the path, zero
// or more segments, so "/api/**" matches "/api". Empty and "." segments are ignored, ".." is resolved in the request
// path (after one percent-decode), matching is case insensitive, and a "*" inside a segment ("*.png") matches any run
// of characters within that segment.
func GlobMatch(pattern, requestPath string) bool {
	ps := splitGlobPath(pattern, false)
	xs := splitGlobPath(requestPath, true)
	for i, p := range ps {
		if p == "**" {
			return i == len(ps)-1
		}
		if i >= len(xs) {
			return false
		}
		if !segGlob(p, xs[i]) {
			return false
		}
	}
	return len(xs) == len(ps)
}

// WildMatch is the case-insensitive match where "*" is any run of characters (user-agent bans); no "*" means exact.
func WildMatch(pattern, text string) bool { return wildcardMatch(pattern, text) }

// ---- helpers -----------------------------------------------------------------------------------------------------------

type normReq struct {
	Request
	method  string
	ip      netip.Addr
	country string
	ja3     string
	ja4     string
}

func parseAddr(s string) netip.Addr {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

func ipInList(ip netip.Addr, entries []string) bool {
	if !ip.IsValid() {
		return false
	}
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if p, err := netip.ParsePrefix(e); err == nil {
			if p.Masked().Contains(ip) {
				return true
			}
		} else if a, err := netip.ParseAddr(e); err == nil && a.Unmap() == ip {
			return true
		}
	}
	return false
}

func entryMatches(kind, value string, r *normReq) bool {
	switch kind {
	case "ip":
		a := parseAddr(value)
		return a.IsValid() && r.ip.IsValid() && a == r.ip
	case "cidr":
		return ipInList(r.ip, []string{value})
	case "country":
		return r.country != "" && strings.ToUpper(value) == r.country
	case "asn":
		v := strings.TrimPrefix(strings.ToUpper(value), "AS")
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || v == "" || v[0] == '+' || v[0] == '-' {
			return false
		}
		return r.ASN != nil && *r.ASN == n
	case "device":
		return r.DeviceToken != "" && value == r.DeviceToken
	case "account":
		return r.AccountRef != "" && value == r.AccountRef
	case "user_agent":
		return r.UA != "" && wildcardMatch(value, r.UA)
	case "ja3":
		return r.ja3 != "" && strings.ToLower(value) == r.ja3
	case "ja4":
		return r.ja4 != "" && strings.ToLower(value) == r.ja4
	}
	return false
}

func expiredAt(exp time.Time, at int64) bool { return !exp.IsZero() && at >= exp.Unix() }

func (h *HoursRule) allowsAt(at int64) bool {
	if len(h.spans) == 0 {
		return true
	}
	loc := h.loc
	if loc == nil {
		loc = time.UTC
	}
	lt := time.Unix(at, 0).In(loc)
	m := lt.Hour()*60 + lt.Minute()
	for _, s := range h.spans {
		a, b := s[0], s[1]
		if a == b || (a < b && a <= m && m < b) || (a > b && (m >= a || m < b)) {
			return true
		}
	}
	return false
}

func botDecision(policy, verdict string) (string, string, bool) {
	if policy == "" || policy == "allow" || (verdict != "bot" && verdict != "suspicious" && verdict != "verified_bot") {
		return "", "", false
	}
	switch policy {
	case "allow_verified":
		if verdict == "bot" {
			return "block", "bot_block", true
		}
		if verdict == "suspicious" {
			return "challenge", "bot_challenge", true
		}
	case "challenge":
		if verdict == "bot" || verdict == "suspicious" {
			return "challenge", "bot_challenge", true
		}
	case "block":
		return "block", "bot_block", true
	}
	return "", "", false
}

type note struct{ rule, reason string }

// Decide evaluates one request against the bundle in the server's order and returns the verdict.
func (b *Bundle) Decide(req Request) Verdict {
	r := &normReq{Request: req}
	r.method = strings.ToUpper(req.Method)
	if r.method == "" {
		r.method = "GET"
	}
	if r.Path == "" {
		r.Path = "/"
	}
	r.ip = parseAddr(req.IP)
	r.country = strings.ToUpper(req.Country)
	r.ja3, r.ja4 = strings.ToLower(req.JA3), strings.ToLower(req.JA4)
	at := r.At

	route := b.Match(r.method, r.Path)
	allowed := false
	for _, a := range b.AllowEntries {
		if entryMatches(a.Kind, a.Value, r) && !expiredAt(a.ExpiresAt, at) {
			allowed = true
			break
		}
	}
	if !allowed {
		for _, a := range b.legacyAllow() {
			if a.IsValid() && r.ip.IsValid() && a.Contains(r.ip) {
				allowed = true
				break
			}
		}
	}
	var notes []note
	d := func(dec, rule, reason string) Verdict { return Verdict{dec, rule, reason} }

	if !allowed {
		for i := range b.Bans {
			bn := &b.Bans[i]
			if expiredAt(bn.ExpiresAt, at) {
				continue
			}
			if len(bn.RouteIDs) > 0 && (route == nil || !inList(bn.RouteIDs, route.ID)) {
				continue
			}
			if !entryMatches(bn.Kind, bn.Value, r) {
				continue
			}
			rule := "ban:" + bn.ID
			switch bn.Action {
			case "block":
				return d("block", rule, "ban_block")
			case "challenge":
				return d("challenge", rule, "ban_challenge")
			case "step_up":
				return d("challenge", rule, "ban_step_up")
			case "review":
				notes = append(notes, note{rule, "ban_review"})
			}
		}
		for _, ind := range b.Intel.Indicators {
			if (ind.Kind == "ip" || ind.Kind == "cidr") && !expiredAt(ind.ExpiresAt, at) && entryMatches(ind.Kind, ind.Value, r) {
				return d("block", "indicator", "indicator")
			}
		}
	}

	if mt := &b.Lockdown.Maintenance; mt.Active && !allowed {
		pass := ipInList(r.ip, mt.AllowIPs)
		for _, p := range mt.AllowPaths {
			if pass {
				break
			}
			pass = GlobMatch(p, r.Path)
		}
		if !pass {
			return d("block", "lockdown.maintenance", "maintenance")
		}
	}

	if b.VPatch.Mode == "report" || b.VPatch.Mode == "block" {
		for _, v := range b.VPatch.Rules {
			if len(v.Methods) > 0 && !inList(v.Methods, r.method) {
				continue
			}
			if GlobMatch(v.Path, r.Path) {
				if b.VPatch.Mode == "block" {
					return d("block", "vpatch:"+v.ID, "vpatch")
				}
				notes = append(notes, note{"vpatch:" + v.ID, "report:vpatch"})
				break
			}
		}
	}

	finish := func(rt *Route, assess string) Verdict {
		if len(notes) > 0 {
			return d("allow", notes[0].rule, notes[0].reason)
		}
		if rt == nil {
			return d("allow", "", "no_route")
		}
		if assess != "" {
			return d("allow", "route:"+rt.ID, "assess:"+assess)
		}
		return d("allow", "route:"+rt.ID, "ok")
	}
	if route == nil {
		return finish(nil, "")
	}
	rid := route.ID

	if route.Money && b.Lockdown.MoneyActive {
		return d("block", "lockdown.money", "money_locked")
	}

	rules := &route.Rules
	report := route.Mode == "report"
	var res *Verdict
	fail := func(key, code string, decision ...string) {
		dec := "block"
		if len(decision) > 0 {
			dec = decision[0]
		}
		if report {
			notes = append(notes, note{"route:" + rid + "." + key, "report:" + code})
			return
		}
		v := d(dec, "route:"+rid+"."+key, code)
		res = &v
	}
	if len(rules.ipDeny) > 0 && containsAny(rules.ipDeny, r.ip) {
		fail("ip_deny", "ip_deny")
	}
	if res == nil && len(rules.ipAllow) > 0 && !containsAny(rules.ipAllow, r.ip) {
		fail("ip_allow", "ip_not_allowed")
	}
	if res == nil && len(rules.CountryDeny) > 0 && r.country != "" && inList(rules.CountryDeny, r.country) {
		fail("country_deny", "country_deny")
	}
	if res == nil && len(rules.CountryAllow) > 0 && !inList(rules.CountryAllow, r.country) {
		fail("country_allow", "country_not_allowed")
	}
	if res == nil && len(rules.ASNDeny) > 0 && r.ASN != nil {
		for _, a := range rules.ASNDeny {
			if a == *r.ASN {
				fail("asn_deny", "asn_deny")
				break
			}
		}
	}
	if res == nil && rules.BlockTor && containsAny(b.Intel.tor, r.ip) {
		fail("block_tor", "tor")
	}
	if res == nil && rules.BlockDatacenter && containsAny(b.Intel.dc, r.ip) {
		fail("block_datacenter", "datacenter")
	}

	verdict := r.BotVerdict
	if verdict == "" && r.UA != "" {
		lua := strings.ToLower(r.UA)
		for _, s := range b.AIAgentUAs {
			if strings.Contains(lua, strings.ToLower(s)) {
				verdict = "ai_agent"
				break
			}
		}
	}
	if res == nil && verdict == "ai_agent" {
		switch rules.AIAgents {
		case "block":
			fail("ai_agents", "ai_agent_block")
		case "challenge":
			fail("ai_agents", "ai_agent_challenge", "challenge")
		}
	}
	if res == nil {
		if dec, code, ok := botDecision(rules.Bots, verdict); ok {
			fail("bots", code, dec)
		}
	}
	if rate := rules.Rate; rate != nil {
		if res == nil && rate.PerIP > 0 && r.RateIPCount > int64(rate.PerIP) {
			fail("rate", "rate_ip", "rate_limited")
		}
		if res == nil && rate.PerAccount > 0 && r.AccountRef != "" && r.RateAcctCount > int64(rate.PerAccount) {
			fail("rate", "rate_account", "rate_limited")
		}
	}
	if res == nil && rules.Hours != nil && !rules.Hours.allowsAt(at) {
		fail("hours", "outside_hours")
	}
	if res == nil && route.hasMaxBody && r.BodyKB != nil && *r.BodyKB > rules.MaxBodyKB {
		fail("max_body_kb", "body_too_large")
	}
	if res == nil && (rules.WAF == "report" || rules.WAF == "block") && r.WAFHit != "" {
		if rules.WAF == "block" {
			fail("waf", "waf_block")
		} else {
			notes = append(notes, note{"route:" + rid + ".waf", "report:waf"})
		}
	}
	if res == nil && rules.RequireChallenge && !r.ChallengePassd {
		fail("require_challenge", "challenge_required", "challenge")
	}
	if res != nil {
		return *res
	}
	assess := ""
	switch x := rules.AssessEvent.(type) {
	case string:
		assess = x
	}
	return finish(route, assess)
}

func containsAny(ps []netip.Prefix, a netip.Addr) bool { return a.IsValid() && contains(ps, a) }

// legacyAllow is the plain-string allow list (CIDRs and IPs) older bundles shipped.
func (b *Bundle) legacyAllow() []netip.Prefix { return b.allow }
