package cc.linearjeph.lof;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The signed per-endpoint policy bundle (CONTRACT-v2 sections O and R) and its local evaluator.
 *
 * <p>Signature: {@code hex(HMAC-SHA256(utf8(bundleKey), canonical(bundle without "signature")))}, see
 * {@link Canonical}. Route matching: {@code *} is one path segment, {@code **} is any remainder, the first route
 * (in bundle order) whose pattern and methods match wins. Rules apply in this order: global deny indicators,
 * {@code ip_allow}, {@code ip_deny}, country, ASN, Tor, datacenter, AI agents, bots, rate, hours, body size,
 * WAF, challenge, assess. The first rule that refuses decides.
 *
 * <p>Assumptions where the contract is silent (documented, not guessed silently): intel lists are plain
 * CIDR/IP strings; {@code indicators} entries are strings or {@code {value|ip|cidr, expires_at?}} objects; when
 * {@code country_allow} is set and the request has no country, the request is refused; {@code bots:
 * allow_verified} lets {@code verifiedBot} requests through and challenges the other bots.
 */
public final class PolicyBundle {
    /** Signature or format failure. */
    public static final class BundleException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public BundleException(String message) { super(message); }
    }

    /** One route entry. */
    public static final class Route {
        public final String pattern;
        public final Set<String> methods;
        public final Map<String, Object> rules;
        public final Object id;

        Route(Object id, String pattern, Set<String> methods, Map<String, Object> rules) {
            this.id = id;
            this.pattern = pattern;
            this.methods = methods;
            this.rules = rules;
        }

        boolean matches(String method, String normalizedPath) {
            if (!methods.isEmpty() && !methods.contains(method.toUpperCase(Locale.ROOT))) return false;
            return globMatch(pattern, normalizedPath);
        }
    }

    /** Result of evaluating a request against the bundle. {@code action == null} means "no rule refused". */
    public static final class Outcome {
        public final Decision.Action action;
        public final String reason;
        public final long retryAfterSeconds;
        public final String assessEvent;
        public final List<String> signals;
        public final Route route;

        Outcome(Decision.Action action, String reason, long retryAfterSeconds, String assessEvent, List<String> signals,
                Route route) {
            this.action = action;
            this.reason = reason;
            this.retryAfterSeconds = retryAfterSeconds;
            this.assessEvent = assessEvent;
            this.signals = signals;
            this.route = route;
        }
    }

    private final Map<String, Object> raw;
    private final List<Route> routes = new ArrayList<>();
    private final Map<String, Object> intel;

    private PolicyBundle(Map<String, Object> raw) {
        this.raw = raw;
        Object rs = raw.get("routes");
        if (rs instanceof List) {
            for (Object o : (List<?>) rs) {
                if (!(o instanceof Map)) continue;
                Map<?, ?> m = (Map<?, ?>) o;
                if (!(m.get("pattern") instanceof String)) continue;
                Set<String> methods = new java.util.LinkedHashSet<>();
                if (m.get("methods") instanceof List) {
                    for (Object x : (List<?>) m.get("methods")) if (x instanceof String) methods.add(((String) x).toUpperCase(Locale.ROOT));
                }
                Map<String, Object> rules = new LinkedHashMap<>();
                if (m.get("rules") instanceof Map) {
                    for (Map.Entry<?, ?> e : ((Map<?, ?>) m.get("rules")).entrySet()) {
                        if (e.getKey() instanceof String) rules.put((String) e.getKey(), e.getValue());
                    }
                }
                routes.add(new Route(m.get("id"), normalizePath((String) m.get("pattern"), true), methods, rules));
            }
        }
        Map<String, Object> in = new LinkedHashMap<>();
        if (raw.get("intel") instanceof Map) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) raw.get("intel")).entrySet()) in.put(String.valueOf(e.getKey()), e.getValue());
        }
        this.intel = in;
    }

    // ---- signature ----

    /** Computes the signature for a bundle map (any existing "signature" key is ignored). */
    public static String sign(Map<String, Object> bundle, String bundleKey) {
        checkKey(bundleKey);
        Map<String, Object> body = new LinkedHashMap<>(bundle);
        body.remove("signature");
        return Lof.hex(Codec.hmac(Codec.utf8(bundleKey), Canonical.bytes(body)));
    }

    public static boolean verifySignature(Map<String, Object> bundle, String bundleKey) {
        if (!(bundle.get("signature") instanceof String)) return false;
        try {
            String want = sign(bundle, bundleKey);
            return Codec.eq(want, ((String) bundle.get("signature")).toLowerCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return false; // floats in the bundle or a bad key: never trusted
        }
    }

    private static void checkKey(String k) {
        if (k == null || !k.startsWith("lofbk_") || k.length() != 49) throw new IllegalArgumentException("bundle key must be lofbk_ + 43 chars");
    }

    /** Parses and verifies in one step. Throws {@link BundleException} on a bad signature or malformed JSON. */
    public static PolicyBundle parse(String json, String bundleKey) {
        Map<String, Object> m;
        try {
            m = Json.readObject(json);
        } catch (IllegalArgumentException e) {
            throw new BundleException("bundle is not valid json");
        }
        if (!verifySignature(m, bundleKey)) throw new BundleException("bundle signature mismatch");
        return new PolicyBundle(m);
    }

    /** For tests and trusted callers who already verified. */
    public static PolicyBundle ofVerified(Map<String, Object> bundle) { return new PolicyBundle(bundle); }

    public Map<String, Object> raw() { return raw; }

    public List<Route> routes() { return routes; }

    public Object version() { return raw.get("version"); }

    // ---- matching ----

    public Route match(String method, String path) {
        String p = normalizePath(path, false);
        for (Route r : routes) if (r.matches(method, p)) return r;
        return null;
    }

    /** Percent-decodes, folds backslashes, collapses slashes, resolves dot segments, strips a trailing slash. */
    public static String normalizePath(String path, boolean isPattern) {
        String s = path == null ? "/" : path;
        int q = s.indexOf('?');
        if (q >= 0) s = s.substring(0, q);
        int h = s.indexOf('#');
        if (h >= 0) s = s.substring(0, h);
        if (!isPattern) {
            for (int i = 0; i < 2 && s.indexOf('%') >= 0; i++) s = pctDecode(s);
        }
        s = s.replace('\\', '/');
        List<String> out = new ArrayList<>();
        for (String seg : s.split("/", -1)) {
            if (seg.isEmpty() || seg.equals(".")) continue;
            if (seg.equals("..") && !isPattern) {
                if (!out.isEmpty()) out.remove(out.size() - 1);
                continue;
            }
            out.add(seg);
        }
        return "/" + String.join("/", out);
    }

    static String pctDecode(String s) {
        java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%' && i + 2 < s.length() && Character.digit(s.charAt(i + 1), 16) >= 0 && Character.digit(s.charAt(i + 2), 16) >= 0) {
                b.write(Character.digit(s.charAt(i + 1), 16) * 16 + Character.digit(s.charAt(i + 2), 16));
                i += 2;
            } else {
                byte[] bs = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
                if (Character.isHighSurrogate(c) && i + 1 < s.length()) {
                    bs = s.substring(i, i + 2).getBytes(StandardCharsets.UTF_8);
                    i++;
                }
                b.write(bs, 0, bs.length);
            }
        }
        return new String(b.toByteArray(), StandardCharsets.UTF_8);
    }

    /** Server-identical glob: {@code *} is one segment, a trailing {@code **} is the rest (possibly empty), case-insensitive. */
    public static boolean globMatch(String pattern, String path) { return Firewall.globMatch(pattern, path); }

    // ---- evaluation ----

    /**
     * Evaluates one request with the shared reference algorithm ({@link Firewall}). The SDK supplies what the
     * server's request carries: rate counts from {@code limiter}, a WAF hit from {@link Waf}, a bot verdict from
     * {@link Agents}. {@code action == null} means "no rule refused" (an allow, possibly with a {@code report:*} reason).
     */
    public Outcome evaluate(GuardRequest r, RateLimiter limiter, long nowMillis) {
        List<String> signals = new ArrayList<>();
        String path = normalizePath(r.path(), false);
        Route route = match(r.method(), path);
        Map<String, Object> rules = route == null ? Map.of() : route.rules;

        Map<String, Object> req = new LinkedHashMap<>();
        req.put("method", r.method());
        req.put("path", path);
        req.put("ip", r.ip());
        req.put("country", r.country());
        req.put("asn", r.asn());
        req.put("ua", r.userAgent());
        req.put("account_ref", r.accountId());
        req.put("at", nowMillis / 1000);
        req.put("challenge_passed", r.challengePassed());
        String ja3 = r.header("x-lof-ja3");
        String ja4 = r.header("x-lof-ja4");
        req.put("ja3", ja3);
        req.put("ja4", ja4);
        req.put("device_token", r.header("x-lof-device"));
        long len = r.contentLength() >= 0 ? r.contentLength() : (r.body() == null ? 0 : r.body().length);
        req.put("body_kb", (len + 1023) / 1024);

        if (r.verifiedBot()) {
            req.put("bot_verdict", "verified_bot");
        } else if (Agents.isAiAgent(r)) {
            req.put("bot_verdict", "ai_agent");
            if (rules.get("ai_agents") != null) signals.add("ai_agent");
        } else if (Agents.isBot(r)) {
            req.put("bot_verdict", "suspicious"); // UA heuristics are not proof of a bot
            if (rules.get("bots") != null) signals.add("bot");
        }

        long retryAfter = 0;
        if (route != null) {
            if (rules.get("rate") instanceof Map && limiter != null) {
                Map<?, ?> rate = (Map<?, ?>) rules.get("rate");
                long window = lng(rate.get("window_s"), 60);
                String rid = String.valueOf(route.id != null ? route.id : route.pattern);
                req.put("rate_ip_count", limiter.count("ip|" + rid + "|" + r.ip(), window, nowMillis));
                if (r.accountId() != null) {
                    req.put("rate_account_count", limiter.count("acct|" + rid + "|" + r.accountId(), window, nowMillis));
                }
                retryAfter = Math.max(1, window - (nowMillis / 1000) % Math.max(1, window));
            }
            String wafMode = str(rules.get("waf"));
            if (wafMode != null && !wafMode.equals("off")) {
                Waf.Verdict v = new Waf(Waf.Mode.BLOCK).inspect(r.path(), r.query(), parseJson(r.body()));
                for (String m : v.matches) signals.add("waf:" + m);
                boolean hit = wafMode.equals("block") ? v.blocked : !v.matches.isEmpty();
                if (hit) req.put("waf_hit", v.matches.isEmpty() ? "waf" : v.matches.get(0));
            }
        }

        Firewall.Result res = Firewall.evaluate(raw, req);
        Decision.Action action;
        switch (res.decision()) {
            case "block": action = Decision.Action.BLOCK; break;
            case "challenge": action = Decision.Action.CHALLENGE; break;
            case "rate_limited": action = Decision.Action.RATE_LIMITED; break;
            default: action = null; break;
        }
        if (res.rule() != null && res.rule().equals("indicator")) signals.add("indicator");
        String assess = res.reason().startsWith("assess:") ? res.reason().substring(7) : null;
        return new Outcome(action, res.reason(), action == Decision.Action.RATE_LIMITED ? retryAfter : 0, assess, signals, route);
    }

    private static String str(Object o) { return o instanceof String ? (String) o : null; }

    private static long lng(Object o, long dflt) { return o instanceof Number ? ((Number) o).longValue() : dflt; }

    private static Object parseJson(byte[] body) {
        if (body == null || body.length == 0 || body.length > 1_048_576) return null;
        try {
            return Json.read(new String(body, StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
