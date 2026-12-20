package cc.linearjeph.lof.adapters;

import cc.linearjeph.lof.Decision;
import cc.linearjeph.lof.GuardRequest;
import cc.linearjeph.lof.LofGuard;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.ByteArrayInputStream;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * Shared glue between the servlet API (jakarta.servlet, Servlet 5+/6) and {@link LofGuard}. Used by
 * {@link LofServletFilter} and {@link LofSpringFilter}. Compiled only when the servlet API is on the classpath.
 */
public final class ServletBridge {
    /** Adapter settings. */
    public static final class Options {
        int trustedProxyHops = 0;
        String countryHeader = "CF-IPCountry";
        long bufferBodyUpTo = 64 * 1024;
        Function<HttpServletRequest, String> accountResolver =
                r -> r.getUserPrincipal() == null ? null : r.getUserPrincipal().getName();

        /** Number of reverse proxies you control in front of the app. 0 = use the socket address only. */
        public Options trustedProxyHops(int n) { trustedProxyHops = Math.max(0, n); return this; }

        /** Header your CDN uses for the visitor's country (empty to ignore). */
        public Options countryHeader(String h) { countryHeader = h; return this; }

        /** JSON bodies up to this size are buffered (and replayed to your app) so the WAF can inspect them. 0 = never read bodies. */
        public Options bufferBodyUpTo(long bytes) { bufferBodyUpTo = Math.max(0, bytes); return this; }

        public Options accountResolver(Function<HttpServletRequest, String> f) { accountResolver = f; return this; }
    }

    private ServletBridge() {}

    /** Result of {@link #enter}: the request to pass on (possibly body-replaying) and the guard input. */
    public static final class Entry {
        public final HttpServletRequest request;
        public final GuardRequest guardRequest;
        public final Decision decision;

        Entry(HttpServletRequest request, GuardRequest guardRequest, Decision decision) {
            this.request = request;
            this.guardRequest = guardRequest;
            this.decision = decision;
        }
    }

    /**
     * Runs the guard. If the decision refuses, the response is already written and {@code decision.allowed()} is false;
     * otherwise continue the chain with {@code entry.request}.
     */
    public static Entry enter(LofGuard guard, Options o, HttpServletRequest req, HttpServletResponse res) throws IOException {
        HttpServletRequest effective = req;
        byte[] body = null;
        String ct = req.getContentType();
        long len = req.getContentLengthLong();
        if (o.bufferBodyUpTo > 0 && ct != null && ct.toLowerCase(java.util.Locale.ROOT).contains("json")
                && len >= 0 && len <= o.bufferBodyUpTo) {
            body = req.getInputStream().readNBytes((int) len);
            effective = new Replay(req, body);
        }
        GuardRequest g = toGuardRequest(req, o, body);
        Decision d = guard.check(g);
        for (Map.Entry<String, String> h : d.headers().entrySet()) res.setHeader(h.getKey(), h.getValue());
        if (!d.allowed()) {
            if (d.tarpitMillis() > 0) {
                try {
                    Thread.sleep(d.tarpitMillis());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            res.setStatus(d.status());
            res.setContentType("application/json");
            res.setCharacterEncoding("UTF-8");
            res.getOutputStream().write(d.body().getBytes(StandardCharsets.UTF_8));
            guard.recordResponse(g, d.status());
        }
        return new Entry(effective, g, d);
    }

    /** Call after the chain returns to feed probe detection and flush when enough has queued. */
    public static void leave(LofGuard guard, GuardRequest g, HttpServletResponse res) {
        guard.recordResponse(g, res.getStatus());
        if (guard.pendingEvents() >= 100) guard.flushEvents();
    }

    static GuardRequest toGuardRequest(HttpServletRequest r, Options o, byte[] body) {
        GuardRequest.Builder b = GuardRequest.builder(r.getMethod(), r.getRequestURI());
        Enumeration<String> names = r.getHeaderNames();
        while (names != null && names.hasMoreElements()) {
            String n = names.nextElement();
            b.header(n, r.getHeader(n));
        }
        Map<String, List<String>> q = new LinkedHashMap<>();
        for (Map.Entry<String, String[]> e : r.getParameterMap().entrySet()) q.put(e.getKey(), Arrays.asList(e.getValue()));
        b.query(q);
        b.ip(clientIp(r, o.trustedProxyHops));
        b.contentLength(r.getContentLengthLong());
        if (body != null) b.body(body);
        if (o.countryHeader != null && !o.countryHeader.isEmpty()) b.country(r.getHeader(o.countryHeader));
        b.accountId(o.accountResolver.apply(r));
        return b.build();
    }

    static String clientIp(HttpServletRequest r, int hops) {
        if (hops > 0) {
            String xff = r.getHeader("X-Forwarded-For");
            if (xff != null) {
                String[] parts = xff.split(",");
                int idx = parts.length - hops;
                if (idx >= 0) return parts[idx].trim();
            }
        }
        return r.getRemoteAddr();
    }

    /** Replays a buffered body to the application. */
    private static final class Replay extends HttpServletRequestWrapper {
        private final byte[] body;

        Replay(HttpServletRequest request, byte[] body) {
            super(request);
            this.body = body;
        }

        @Override
        public ServletInputStream getInputStream() {
            ByteArrayInputStream in = new ByteArrayInputStream(body);
            return new ServletInputStream() {
                @Override public boolean isFinished() { return in.available() == 0; }

                @Override public boolean isReady() { return true; }

                @Override public void setReadListener(ReadListener l) { throw new UnsupportedOperationException("sync only"); }

                @Override public int read() { return in.read(); }
            };
        }

        @Override
        public BufferedReader getReader() {
            return new BufferedReader(new InputStreamReader(getInputStream(), StandardCharsets.UTF_8));
        }
    }
}
