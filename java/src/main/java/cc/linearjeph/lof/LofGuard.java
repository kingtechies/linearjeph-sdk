package cc.linearjeph.lof;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * Framework-neutral request guard. Give it a {@link GuardRequest}; it returns a {@link Decision}. It combines,
 * in this order: probe/scanner paths, the signed per-route policy bundle (deny lists, geo, Tor/datacenter,
 * AI agents, bots, rate, hours, body size, WAF, challenge), a global WAF, CSRF on unsafe methods, and the LOF
 * {@code assess} call for routes that name an {@code assess_event}. Defaults are fail-open (logged warning) with an
 * 800 ms assess timeout; set {@code failOpen(false)} to refuse when LOF cannot be reached.
 *
 * <p>The guard never reads or stores request bodies beyond the bytes you hand it.
 */
public final class LofGuard {
    /** Configuration builder. Everything is optional. */
    public static final class Config {
        private Supplier<PolicyBundle> bundle = () -> null;
        private Function<Map<String, Object>, Map<String, Object>> assessor;
        private Function<GuardRequest, Map<String, Object>> assessBuilder;
        private long assessTimeoutMs = 800;
        private boolean failOpen = true;
        private Waf.Mode wafMode = Waf.Mode.REPORT;
        private long maxBodyBytes = 0;
        private byte[] csrfSecret;
        private String csrfCookie = "lof_csrf";
        private String csrfHeader = "x-csrf-token";
        private Function<GuardRequest, String> sessionId = r -> null;
        private RateLimiter limiter = new RateLimiter();
        private SecureHeaders.Options headers = new SecureHeaders.Options();
        private LongSupplier clockMillis = System::currentTimeMillis;
        private Decision.Action probeAction;
        private Consumer<String> warn = m -> { };
        private Consumer<List<Map<String, Object>>> eventSink;
        private String passHeader = "lof-challenge-token";
        private java.util.function.Predicate<String> passVerifier;

        /** Source of the signed bundle, usually a {@link BundleSource}. */
        public Config bundle(Supplier<PolicyBundle> s) { bundle = s; return this; }

        /** Wires bundle fetching, assess and event reporting to a client in one call. */
        public Config client(LofClient c, String bundleKey) {
            this.bundle = new BundleSource(c, bundleKey, m -> this.warn.accept(m));
            this.assessor = c::assess;
            this.eventSink = c::netEvents;
            return this;
        }

        public Config assessor(Function<Map<String, Object>, Map<String, Object>> f) { assessor = f; return this; }

        /** Customise the assess request (add amount_kobo, identifiers, device). Default sends event, user_ref, ip, channel. */
        public Config assessBuilder(Function<GuardRequest, Map<String, Object>> f) { assessBuilder = f; return this; }

        public Config assessTimeoutMs(long ms) { assessTimeoutMs = ms; return this; }

        public Config failOpen(boolean b) { failOpen = b; return this; }

        public Config wafMode(Waf.Mode m) { wafMode = m; return this; }

        /** Refuse requests declaring more than this many bytes (0 = off). */
        public Config maxBodyBytes(long n) { maxBodyBytes = n; return this; }

        /** Enables CSRF checks on unsafe methods for cookie-bearing requests. Needs {@link #sessionId}. */
        public Config csrf(byte[] secret, Function<GuardRequest, String> sessionIdResolver) {
            Codec.requireSecret(secret, "csrf secret");
            csrfSecret = secret.clone();
            sessionId = sessionIdResolver;
            return this;
        }

        public Config csrfNames(String cookie, String headerLowerCase) { csrfCookie = cookie; csrfHeader = headerLowerCase; return this; }

        public Config rateLimiter(RateLimiter l) { limiter = l; return this; }

        public Config headers(SecureHeaders.Options o) { headers = o; return this; }

        public Config clock(LongSupplier millis) { clockMillis = millis; return this; }

        /** What to do with requests for scanner paths such as /.env. Null (default) only reports them. */
        public Config probeAction(Decision.Action a) { probeAction = a; return this; }

        public Config warn(Consumer<String> w) { warn = w; return this; }

        /**
         * Verifies a {@code lofc_} challenge pass read from the request. When the caller did not set
         * {@link GuardRequest.Builder#challengePassed(boolean)}, the guard reads the pass from the
         * {@code LOF-Challenge-Token} header (see {@link #passHeader}) and counts the challenge as passed only if this
         * returns true. Without a verifier the header is ignored: an unverified token never lifts a challenge.
         */
        public Config passVerifier(java.util.function.Predicate<String> v) { passVerifier = v; return this; }

        /** Header carrying the pass (default {@code LOF-Challenge-Token}). */
        public Config passHeader(String name) { passHeader = name.toLowerCase(java.util.Locale.ROOT); return this; }

        public Config eventSink(Consumer<List<Map<String, Object>>> s) { eventSink = s; return this; }
    }

    private static final int MAX_QUEUE = 1000;

    private final Config c;
    private final BlockingQueue<Map<String, Object>> events = new ArrayBlockingQueue<>(MAX_QUEUE);

    public LofGuard(Config config) { this.c = config; }

    private GuardRequest withPass(GuardRequest r) {
        if (r.challengePassed() || c.passVerifier == null) return r;
        String t = r.header(c.passHeader);
        if (t == null) return r;
        t = t.trim();
        if (!t.startsWith("lofc_") || t.length() >= 2048) return r;
        boolean ok;
        try {
            ok = c.passVerifier.test(t);
        } catch (RuntimeException e) {
            ok = false;
        }
        if (!ok) return r;
        return new GuardRequest(r.method(), r.path(), r.query(), r.headers(), r.ip(), r.body(), r.contentLength(),
                r.country(), r.asn(), r.accountId(), true, r.verifiedBot());
    }

    public Decision check(GuardRequest request) {
        GuardRequest r = withPass(request);
        String requestId = "lofreq_" + Lof.hex(Codec.random(8));
        Map<String, String> base = new LinkedHashMap<>(SecureHeaders.secure(c.headers).headers);
        base.put("LOF-Request-Id", requestId);
        List<String> signals = new ArrayList<>();
        String path = PolicyBundle.normalizePath(r.path(), false);

        if (Agents.isScannerPath(path)) {
            signals.add("probe");
            if (c.probeAction != null) return refuse(c.probeAction, "probe", requestId, base, signals, 0);
        }
        if (c.maxBodyBytes > 0 && r.contentLength() > c.maxBodyBytes) {
            return refuse(Decision.Action.BLOCK, "body_too_large", requestId, base, signals, 0);
        }

        PolicyBundle bundle = null;
        try {
            bundle = c.bundle.get();
        } catch (RuntimeException e) {
            c.warn.accept("LOF bundle unavailable: " + e.getClass().getSimpleName());
        }
        PolicyBundle.Outcome o = null;
        if (bundle != null) {
            o = bundle.evaluate(r, c.limiter, c.clockMillis.getAsLong());
            signals.addAll(o.signals);
            if (o.action != null) return refuse(o.action, o.reason, requestId, base, signals, o.retryAfterSeconds);
        }

        boolean routeHasWaf = o != null && o.route != null && o.route.rules.get("waf") != null;
        if (!routeHasWaf && c.wafMode != Waf.Mode.OFF) {
            Waf.Verdict v = new Waf(c.wafMode).inspect(r.path(), r.query(), null);
            for (String m : v.matches) signals.add("waf:" + m);
            if (v.blocked) return refuse(Decision.Action.BLOCK, "waf_blocked", requestId, base, signals, 0);
        }

        if (c.csrfSecret != null && Csrf.isUnsafeMethod(r.method()) && r.header("cookie") != null) {
            String sid = c.sessionId.apply(r);
            if (sid != null) {
                String cookie = cookieValue(r.header("cookie"), c.csrfCookie);
                if (!Csrf.verifyDoubleSubmit(cookie, r.header(c.csrfHeader), sid, c.csrfSecret)) {
                    return refuse(Decision.Action.BLOCK, "csrf_failed", requestId, base, signals, 0);
                }
            }
        }

        if (o != null && o.assessEvent != null && c.assessor != null) {
            Decision d = assess(r, o.assessEvent, requestId, base, signals);
            if (d != null) return d;
        }
        return new Decision(Decision.Action.ALLOW, 200, "ok", requestId, 0, 0, base, signals);
    }

    private Decision assess(GuardRequest r, String event, String requestId, Map<String, String> base, List<String> signals) {
        Map<String, Object> req;
        if (c.assessBuilder != null) {
            req = new LinkedHashMap<>(c.assessBuilder.apply(r));
        } else {
            if (r.accountId() == null) return null; // nothing to assess without a user
            req = new LinkedHashMap<>();
            req.put("user_ref", r.accountId());
            req.put("ip", r.ip());
            req.put("channel", "api");
        }
        req.put("event", event);
        req.putIfAbsent("event_id", requestId);
        try {
            Map<String, Object> res = CompletableFuture.supplyAsync(() -> c.assessor.apply(req))
                    .get(c.assessTimeoutMs, TimeUnit.MILLISECONDS);
            Object decision = res.get("decision");
            signals.add("assess:" + decision);
            if ("deny".equals(decision)) return refuse(Decision.Action.BLOCK, "assess_deny", requestId, base, signals, 0);
            if ("review".equals(decision) || "step_up".equals(decision)) {
                if (!r.challengePassed()) return refuse(Decision.Action.CHALLENGE, "assess_" + decision, requestId, base, signals, 0);
            }
            return null;
        } catch (TimeoutException | ExecutionException e) {
            return assessUnavailable(requestId, base, signals, e.getClass().getSimpleName());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return assessUnavailable(requestId, base, signals, "interrupted");
        }
    }

    private Decision assessUnavailable(String requestId, Map<String, String> base, List<String> signals, String why) {
        c.warn.accept("LOF assess unavailable (" + why + "); " + (c.failOpen ? "failing open" : "failing closed"));
        signals.add("assess:unavailable");
        if (c.failOpen) return null;
        Map<String, String> h = new LinkedHashMap<>(base);
        return new Decision(Decision.Action.BLOCK, 503, "assess_unavailable", requestId, 0, 0, h, signals);
    }

    private static Decision refuse(Decision.Action a, String reason, String requestId, Map<String, String> base,
                                   List<String> signals, long retryAfter) {
        Map<String, String> h = new LinkedHashMap<>(base);
        int status;
        long tarpit = 0;
        switch (a) {
            case CHALLENGE:
                status = 401;
                h.put("LOF-Challenge", "required");
                break;
            case RATE_LIMITED:
                status = 429;
                h.put("Retry-After", Long.toString(Math.max(1, retryAfter)));
                break;
            case TARPIT:
                status = 403;
                tarpit = 2000;
                break;
            case ALLOW:
                return new Decision(a, 200, reason, requestId, 0, 0, h, signals);
            default:
                status = 403;
        }
        return new Decision(a, status, reason, requestId, a == Decision.Action.RATE_LIMITED ? Math.max(1, retryAfter) : 0, tarpit, h, signals);
    }

    private static String cookieValue(String header, String name) {
        for (String part : header.split(";")) {
            int eq = part.indexOf('=');
            if (eq > 0 && part.substring(0, eq).trim().equals(name)) return part.substring(eq + 1).trim();
        }
        return null;
    }

    // ---- probe-detection events (bounded queue, drop on overflow) ----

    /** Records the final status of a request so the server can spot scanning. Never stores the query string. */
    public void recordResponse(GuardRequest r, int status) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("ip", r.ip());
        String p = r.path();
        int q = p.indexOf('?');
        if (q >= 0) p = p.substring(0, q);
        e.put("path", p.length() > 256 ? p.substring(0, 256) : p);
        e.put("status", (long) status);
        String ua = r.userAgent();
        e.put("ua", ua.length() > 200 ? ua.substring(0, 200) : ua);
        e.put("at", c.clockMillis.getAsLong() / 1000);
        events.offer(e); // full queue: drop, never block the request
    }

    public int pendingEvents() { return events.size(); }

    /** Sends up to 500 queued events through the sink. Failures drop the batch (best effort). Returns events sent. */
    public int flushEvents() {
        if (c.eventSink == null) return 0;
        List<Map<String, Object>> batch = new ArrayList<>();
        events.drainTo(batch, 500);
        if (batch.isEmpty()) return 0;
        try {
            c.eventSink.accept(batch);
            return batch.size();
        } catch (RuntimeException e) {
            c.warn.accept("LOF event batch dropped: " + e.getClass().getSimpleName());
            return 0;
        }
    }
}
