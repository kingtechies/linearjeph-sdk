package cc.linearjeph.lof;

import java.net.InetAddress;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Pure policy evaluator, a line-for-line port of the server firewall ({@code apps/api-core/lofwall/evaluate.py},
 * CONTRACT-v2 sections O, P and R). Every SDK must give the same answer for the same bundle and request; the shared
 * vectors are {@code docs/lof/vectors-v2-firewall.json}.
 *
 * <p>Order: route match, bans (allow-list wins) and intel indicators, maintenance lockdown, virtual patches, money kill
 * switch, then route rules: ip_deny, ip_allow, country_deny, country_allow, asn_deny, block_tor, block_datacenter,
 * ai_agents, bots, rate, hours, max_body_kb, waf, require_challenge, assess_event. The request carries the rate counts
 * ({@code rate_ip_count}, {@code rate_account_count}) and {@code waf_hit}; this class does no counting itself.
 */
public final class Firewall {
    private Firewall() {}

    /** {@code decision} is allow, challenge, block or rate_limited; {@code rule} may be null; {@code reason} is a stable code. */
    public record Result(String decision, String rule, String reason) {}

    // ---------------------------------------------------------------- path + glob

    static List<String> splitPath(String path, boolean resolve) {
        String p = path == null ? "" : path;
        for (char ch : new char[] {'?', '#'}) {
            int i = p.indexOf(ch);
            if (i >= 0) p = p.substring(0, i);
        }
        List<String> out = new ArrayList<>();
        for (String seg : p.split("/", -1)) {
            if (seg.isEmpty() || seg.equals(".")) continue;
            if (seg.equals("..") && resolve) {
                if (!out.isEmpty()) out.remove(out.size() - 1);
                continue;
            }
            out.add(seg);
        }
        return out;
    }

    /** {@code *} is one segment, a trailing {@code **} is the rest (zero or more segments), case-insensitive, {@code ..} resolved in the path. */
    public static boolean globMatch(String pattern, String path) {
        List<String> ps = splitPath(pattern, false);
        String decoded = path == null ? "" : path;
        if (decoded.indexOf('%') >= 0) decoded = PolicyBundle.pctDecode(decoded);
        List<String> xs = splitPath(decoded, true);
        for (int i = 0; i < ps.size(); i++) {
            String p = ps.get(i).toLowerCase(Locale.ROOT);
            if (p.equals("**")) return i == ps.size() - 1;
            if (i >= xs.size()) return false;
            if (!p.equals("*") && !segmentMatch(p, xs.get(i).toLowerCase(Locale.ROOT))) return false;
        }
        return xs.size() == ps.size();
    }

    /** One segment; a segment with {@code *} inside text (such as {@code *.png}) matches runs within the segment only. */
    private static boolean segmentMatch(String pat, String seg) {
        if (pat.indexOf('*') < 0) return pat.equals(seg);
        return wildMatch(pat, seg);
    }

    /** Case-insensitive match where {@code *} is any run of characters; without {@code *} it is an exact match. */
    static boolean wildMatch(String pattern, String text) {
        String p = pattern.toLowerCase(Locale.ROOT);
        String t = text.toLowerCase(Locale.ROOT);
        if (!p.contains("*")) return p.equals(t);
        String[] parts = p.split("\\*", -1);
        if (!t.startsWith(parts[0])) return false;
        int pos = parts[0].length();
        for (int i = 1; i < parts.length - 1; i++) {
            int idx = t.indexOf(parts[i], pos);
            if (idx < 0) return false;
            pos = idx + parts[i].length();
        }
        String last = parts[parts.length - 1];
        return t.endsWith(last) && t.length() - last.length() >= pos;
    }

    static boolean routeMatches(Map<?, ?> route, String method, String path) {
        List<String> methods = strList(route.get("methods"));
        if (!methods.isEmpty()) {
            boolean any = false;
            for (String m : methods) any |= m.toUpperCase(Locale.ROOT).equals(method.toUpperCase(Locale.ROOT));
            if (!any) return false;
        }
        Object pat = route.get("pattern");
        return globMatch(pat == null ? "" : String.valueOf(pat), path);
    }

    /** First route in bundle order whose glob and methods match, or null. */
    public static Map<?, ?> matchRoute(Object routes, String method, String path) {
        if (routes instanceof List) {
            for (Object r : (List<?>) routes) {
                if (r instanceof Map && routeMatches((Map<?, ?>) r, method, path)) return (Map<?, ?>) r;
            }
        }
        return null;
    }

    // ---------------------------------------------------------------- helpers

    private static Map<?, ?> map(Object o) { return o instanceof Map ? (Map<?, ?>) o : Map.of(); }

    private static List<?> list(Object o) { return o instanceof List ? (List<?>) o : List.of(); }

    private static List<String> strList(Object o) {
        List<String> out = new ArrayList<>();
        for (Object x : list(o)) out.add(String.valueOf(x));
        return out;
    }

    /** Python truthiness for the JSON values the evaluator tests. */
    private static boolean truthy(Object o) {
        if (o == null) return false;
        if (o instanceof Boolean) return (Boolean) o;
        if (o instanceof Number) return ((Number) o).doubleValue() != 0;
        if (o instanceof String) return !((String) o).isEmpty();
        if (o instanceof List) return !((List<?>) o).isEmpty();
        if (o instanceof Map) return !((Map<?, ?>) o).isEmpty();
        return true;
    }

    private static Long intOrNull(Object v) {
        if (v == null || v instanceof Boolean) return null;
        if (v instanceof Number) return ((Number) v).longValue();
        try {
            return Long.parseLong(String.valueOf(v).trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static long intOr0(Object v) {
        Long n = intOrNull(v);
        return n == null ? 0 : n;
    }

    private static String strOr(Object v, String dflt) { return truthy(v) ? String.valueOf(v) : dflt; }

    private static boolean ipIn(InetAddress ip, List<String> entries) {
        if (ip == null) return false;
        for (String e : entries) if (Ip.inCidr(ip, e)) return true;
        return false;
    }

    // ---------------------------------------------------------------- request

    private static final class Req {
        String method;
        String path;
        InetAddress ip;
        String country;
        Long asn;
        String ua;
        String accountRef;
        String deviceToken;
        String ja3;
        String ja4;
        Long bodyKb;
        long at;
        String botVerdict;
        long rateIp;
        long rateAccount;
        boolean wafHit;
        boolean challengePassed;
    }

    private static Req norm(Map<String, Object> q) {
        Map<String, Object> req = q == null ? Map.of() : q;
        Req r = new Req();
        r.method = strOr(req.get("method"), "GET").toUpperCase(Locale.ROOT);
        r.path = strOr(req.get("path"), "/");
        r.ip = req.get("ip") == null ? null : Ip.parse(String.valueOf(req.get("ip")));
        r.country = strOr(req.get("country"), "").toUpperCase(Locale.ROOT);
        r.asn = intOrNull(req.get("asn"));
        r.ua = strOr(req.get("ua"), "");
        r.accountRef = strOr(req.get("account_ref"), "");
        r.deviceToken = strOr(req.get("device_token"), "");
        r.ja3 = strOr(req.get("ja3"), "").toLowerCase(Locale.ROOT);
        r.ja4 = strOr(req.get("ja4"), "").toLowerCase(Locale.ROOT);
        r.bodyKb = intOrNull(req.get("body_kb"));
        r.at = intOr0(req.get("at"));
        r.botVerdict = truthy(req.get("bot_verdict")) ? String.valueOf(req.get("bot_verdict")) : null;
        r.rateIp = intOr0(req.get("rate_ip_count"));
        r.rateAccount = intOr0(req.get("rate_account_count"));
        r.wafHit = truthy(req.get("waf_hit"));
        r.challengePassed = truthy(req.get("challenge_passed"));
        return r;
    }

    private static Result d(String decision, String rule, String reason) { return new Result(decision, rule, reason); }

    // ---------------------------------------------------------------- bans and allow-list

    private static boolean entryMatches(String kind, Object rawValue, Req r) {
        String value = rawValue == null ? "" : String.valueOf(rawValue);
        switch (kind) {
            case "ip": {
                InetAddress ip = Ip.parse(value);
                return ip != null && r.ip != null && ip.equals(r.ip);
            }
            case "cidr":
                return r.ip != null && Ip.inCidr(r.ip, value);
            case "country":
                return !r.country.isEmpty() && value.toUpperCase(Locale.ROOT).equals(r.country);
            case "asn": {
                String v = value.toUpperCase(Locale.ROOT);
                if (v.startsWith("AS")) v = v.substring(2);
                if (r.asn == null || v.isEmpty()) return false;
                for (int i = 0; i < v.length(); i++) if (v.charAt(i) < '0' || v.charAt(i) > '9') return false;
                try {
                    return Long.parseLong(v) == r.asn;
                } catch (NumberFormatException e) {
                    return false;
                }
            }
            case "device":
                return !r.deviceToken.isEmpty() && value.equals(r.deviceToken);
            case "account":
                return !r.accountRef.isEmpty() && value.equals(r.accountRef);
            case "user_agent":
                return !r.ua.isEmpty() && wildMatch(value, r.ua);
            case "ja3":
                return !r.ja3.isEmpty() && value.toLowerCase(Locale.ROOT).equals(r.ja3);
            case "ja4":
                return !r.ja4.isEmpty() && value.toLowerCase(Locale.ROOT).equals(r.ja4);
            default:
                return false;
        }
    }

    /** Bundle scope is "app" (empty list) or {"routes": [ids]}; a bare id list is accepted too. */
    static List<?> banScope(Object scope) {
        if (scope instanceof Map) return list(((Map<?, ?>) scope).get("routes"));
        if (scope instanceof List) return (List<?>) scope;
        return List.of();
    }

    private static boolean expired(Map<?, ?> entry, long at) {
        Object exp = entry.get("expires_at");
        Long e = exp == null ? null : intOrNull(exp);
        return e != null && at >= e;
    }

    private static boolean allowListed(Object allow, Req r) {
        for (Object a : list(allow)) {
            Map<?, ?> m = map(a);
            Object kind = m.get("kind");
            if (entryMatches(kind == null ? "" : String.valueOf(kind), m.get("value"), r) && !expired(m, r.at)) return true;
        }
        return false;
    }

    // ---------------------------------------------------------------- hours

    private static int hm(String text) {
        int c = text.indexOf(':');
        return Integer.parseInt(text.substring(0, c).trim()) * 60 + Integer.parseInt(text.substring(c + 1).trim());
    }

    private static boolean inHours(Map<?, ?> hours, long at) {
        List<?> windows = list(hours.get("allow"));
        if (windows.isEmpty()) return true;
        ZoneId zone;
        try {
            zone = ZoneId.of(strOr(hours.get("tz"), "UTC"));
        } catch (java.time.DateTimeException e) {
            zone = ZoneId.of("UTC");
        }
        ZonedDateTime local = Instant.ofEpochSecond(at).atZone(zone);
        int mins = local.getHour() * 60 + local.getMinute();
        for (Object w : windows) {
            List<?> pair = list(w);
            if (pair.size() < 2) continue;
            int s;
            int e;
            try {
                s = hm(String.valueOf(pair.get(0)));
                e = hm(String.valueOf(pair.get(1)));
            } catch (RuntimeException bad) {
                continue;
            }
            if (s == e) return true;
            if ((s < e && s <= mins && mins < e) || (s > e && (mins >= s || mins < e))) return true;
        }
        return false;
    }

    // ---------------------------------------------------------------- bots

    private static String[] botDecision(Object policy, String verdict) {
        String p = policy == null ? "" : String.valueOf(policy);
        if (p.isEmpty() || p.equals("allow") || verdict == null
                || !(verdict.equals("bot") || verdict.equals("suspicious") || verdict.equals("verified_bot"))) return null;
        boolean bad = verdict.equals("bot") || verdict.equals("suspicious");
        switch (p) {
            case "allow_verified":
                if (verdict.equals("bot")) return new String[] {"block", "bot_block"};
                if (verdict.equals("suspicious")) return new String[] {"challenge", "bot_challenge"};
                return null;
            case "challenge":
                return bad ? new String[] {"challenge", "bot_challenge"} : null;
            case "block":
                return new String[] {"block", "bot_block"};
            default:
                return null;
        }
    }

    // ---------------------------------------------------------------- evaluator

    private static final class Ctx {
        final List<String[]> notes = new ArrayList<>();
        Result res;
        boolean report;
        Object rid;

        void fail(String key, String code, String decision) {
            if (report) {
                notes.add(new String[] {"route:" + rid + "." + key, "report:" + code});
                return;
            }
            res = d(decision, "route:" + rid + "." + key, code);
        }
    }

    public static Result evaluate(Map<String, Object> bundle, Map<String, Object> request) {
        Req r = norm(request);
        long at = r.at;
        Map<?, ?> route = matchRoute(bundle.get("routes"), r.method, r.path);
        boolean allowed = allowListed(bundle.get("allow"), r);
        Map<?, ?> intel = map(bundle.get("intel"));
        Map<?, ?> lock = map(bundle.get("lockdown"));
        List<String[]> notes = new ArrayList<>();

        if (!allowed) {
            for (Object bo : list(bundle.get("bans"))) {
                Map<?, ?> b = map(bo);
                if (expired(b, at)) continue;
                List<?> scope = banScope(b.get("scope"));
                if (!scope.isEmpty() && (route == null || !scope.contains(route.get("id")))) continue;
                Object kind = b.get("kind");
                if (!entryMatches(kind == null ? "" : String.valueOf(kind), b.get("value"), r)) continue;
                String rule = "ban:" + b.get("id");
                String action = b.get("action") == null ? "block" : String.valueOf(b.get("action"));
                switch (action) {
                    case "block": return d("block", rule, "ban_block");
                    case "challenge": return d("challenge", rule, "ban_challenge");
                    case "step_up": return d("challenge", rule, "ban_step_up");
                    case "review": notes.add(new String[] {rule, "ban_review"}); break;
                    default: break;
                }
            }
            for (Object io : list(intel.get("indicators"))) {
                Map<?, ?> ind = map(io);
                Object type = ind.get("type");
                if (("ip".equals(type) || "cidr".equals(type)) && !expired(ind, at)
                        && entryMatches((String) type, ind.get("value"), r)) {
                    return d("block", "indicator", "indicator");
                }
            }
        }

        Map<?, ?> maint = map(lock.get("maintenance"));
        if (truthy(maint.get("active")) && !allowed) {
            boolean pass = ipIn(r.ip, strList(maint.get("allow_ips")));
            if (!pass) for (String p : strList(maint.get("allow_paths"))) pass |= globMatch(p, r.path);
            if (!pass) return d("block", "lockdown.maintenance", "maintenance");
        }

        Map<?, ?> vp = map(bundle.get("vpatch"));
        Object vmode = vp.get("mode");
        if ("report".equals(vmode) || "block".equals(vmode)) {
            for (Object vo : list(vp.get("rules"))) {
                Map<?, ?> v = map(vo);
                List<String> vm = strList(v.get("methods"));
                if (!vm.isEmpty()) {
                    boolean any = false;
                    for (String m : vm) any |= m.toUpperCase(Locale.ROOT).equals(r.method);
                    if (!any) continue;
                }
                if (globMatch(v.get("path") == null ? "" : String.valueOf(v.get("path")), r.path)) {
                    if ("block".equals(vmode)) return d("block", "vpatch:" + v.get("id"), "vpatch");
                    notes.add(new String[] {"vpatch:" + v.get("id"), "report:vpatch"});
                    break;
                }
            }
        }

        if (route == null) return finish(notes, null, null);
        Object rid = route.get("id");

        if (truthy(route.get("money")) && truthy(map(lock.get("money")).get("active"))) {
            return d("block", "lockdown.money", "money_locked");
        }

        Map<?, ?> rules = map(route.get("rules"));
        Ctx c = new Ctx();
        c.rid = rid;
        c.report = "report".equals(route.get("mode"));
        c.notes.addAll(notes);

        InetAddress ip = r.ip;
        if (truthy(rules.get("ip_deny")) && ipIn(ip, strList(rules.get("ip_deny")))) c.fail("ip_deny", "ip_deny", "block");
        if (c.res == null && truthy(rules.get("ip_allow")) && !ipIn(ip, strList(rules.get("ip_allow")))) {
            c.fail("ip_allow", "ip_not_allowed", "block");
        }
        if (c.res == null && truthy(rules.get("country_deny")) && !r.country.isEmpty()
                && upper(strList(rules.get("country_deny"))).contains(r.country)) {
            c.fail("country_deny", "country_deny", "block");
        }
        if (c.res == null && truthy(rules.get("country_allow")) && !upper(strList(rules.get("country_allow"))).contains(r.country)) {
            c.fail("country_allow", "country_not_allowed", "block");
        }
        if (c.res == null && truthy(rules.get("asn_deny")) && r.asn != null) {
            for (Object a : list(rules.get("asn_deny"))) {
                String as = String.valueOf(a).trim();
                if (as.regionMatches(true, 0, "AS", 0, 2)) as = as.substring(2);
                Long n = intOrNull(as);
                if (n != null && n.equals(r.asn)) {
                    c.fail("asn_deny", "asn_deny", "block");
                    break;
                }
            }
        }
        if (c.res == null && truthy(rules.get("block_tor")) && ipIn(ip, strList(intel.get("tor_cidrs")))) {
            c.fail("block_tor", "tor", "block");
        }
        if (c.res == null && truthy(rules.get("block_datacenter")) && ipIn(ip, strList(intel.get("datacenter_cidrs_compact")))) {
            c.fail("block_datacenter", "datacenter", "block");
        }

        String verdict = r.botVerdict;
        if (verdict == null && !r.ua.isEmpty()) {
            String lua = r.ua.toLowerCase(Locale.ROOT);
            for (String s : strList(bundle.get("ai_agent_uas"))) {
                if (lua.contains(s.toLowerCase(Locale.ROOT))) {
                    verdict = "ai_agent";
                    break;
                }
            }
        }
        if (c.res == null && "ai_agent".equals(verdict)) {
            Object pol = rules.get("ai_agents");
            if ("block".equals(pol)) c.fail("ai_agents", "ai_agent_block", "block");
            else if ("challenge".equals(pol)) c.fail("ai_agents", "ai_agent_challenge", "challenge");
        }
        if (c.res == null) {
            String[] bd = botDecision(rules.get("bots"), verdict);
            if (bd != null) c.fail("bots", bd[1], bd[0]);
        }

        Map<?, ?> rate = map(rules.get("rate"));
        if (c.res == null && truthy(rate.get("per_ip")) && r.rateIp > intOr0(rate.get("per_ip"))) {
            c.fail("rate", "rate_ip", "rate_limited");
        }
        if (c.res == null && truthy(rate.get("per_account")) && !r.accountRef.isEmpty()
                && r.rateAccount > intOr0(rate.get("per_account"))) {
            c.fail("rate", "rate_account", "rate_limited");
        }
        if (c.res == null && truthy(rules.get("hours")) && !inHours(map(rules.get("hours")), at)) {
            c.fail("hours", "outside_hours", "block");
        }
        if (c.res == null && rules.get("max_body_kb") != null && r.bodyKb != null && r.bodyKb > intOr0(rules.get("max_body_kb"))) {
            c.fail("max_body_kb", "body_too_large", "block");
        }
        Object waf = rules.get("waf");
        if (c.res == null && ("report".equals(waf) || "block".equals(waf)) && r.wafHit) {
            if ("block".equals(waf)) c.fail("waf", "waf_block", "block");
            else c.notes.add(new String[] {"route:" + rid + ".waf", "report:waf"});
        }
        if (c.res == null && truthy(rules.get("require_challenge")) && !r.challengePassed) {
            c.fail("require_challenge", "challenge_required", "challenge");
        }
        if (c.res != null) return c.res;
        Object ae = rules.get("assess_event");
        return finish(c.notes, route, truthy(ae) ? String.valueOf(ae) : null);
    }

    private static List<String> upper(List<String> in) {
        List<String> out = new ArrayList<>();
        for (String s : in) out.add(s.toUpperCase(Locale.ROOT));
        return out;
    }

    private static Result finish(List<String[]> notes, Map<?, ?> route, String assessEvent) {
        if (!notes.isEmpty()) return d("allow", notes.get(0)[0], notes.get(0)[1]);
        if (route == null) return d("allow", null, "no_route");
        if (assessEvent != null) return d("allow", "route:" + route.get("id"), "assess:" + assessEvent);
        return d("allow", "route:" + route.get("id"), "ok");
    }
}
