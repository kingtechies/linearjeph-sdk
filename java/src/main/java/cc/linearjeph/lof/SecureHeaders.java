package cc.linearjeph.lof;

import java.util.LinkedHashMap;
import java.util.Map;

/** Security response headers with a per-response CSP nonce. */
public final class SecureHeaders {
    private SecureHeaders() {}

    /** Header values plus the CSP nonce to put on your inline script/style tags. */
    public static final class Result {
        public final String nonce;
        public final Map<String, String> headers;

        Result(String nonce, Map<String, String> headers) {
            this.nonce = nonce;
            this.headers = headers;
        }
    }

    public static final class Options {
        private boolean hsts = true;
        private long hstsMaxAge = 63_072_000L;
        private boolean hstsPreload;
        private boolean api;
        private String extraConnectSrc = "";
        private String frameAncestors = "'none'";

        /** HSTS on by default. Turn off only for plain-http local development. */
        public Options hsts(boolean on) { hsts = on; return this; }

        public Options hstsMaxAge(long seconds) { hstsMaxAge = seconds; return this; }

        public Options hstsPreload(boolean on) { hstsPreload = on; return this; }

        /** JSON API mode: a locked-down CSP (default-src 'none') and no-store caching. */
        public Options api(boolean on) { api = on; return this; }

        /** Extra origins for connect-src, space separated (page mode). */
        public Options connectSrc(String origins) {
            if (origins.indexOf(';') >= 0 || origins.indexOf('\n') >= 0 || origins.indexOf('\r') >= 0) {
                throw new IllegalArgumentException("invalid connect-src");
            }
            extraConnectSrc = origins;
            return this;
        }

        /** frame-ancestors source list, default 'none'. */
        public Options frameAncestors(String v) {
            if (v.indexOf(';') >= 0 || v.indexOf('\n') >= 0 || v.indexOf('\r') >= 0) throw new IllegalArgumentException("invalid frame-ancestors");
            frameAncestors = v;
            return this;
        }
    }

    public static Result secure() { return secure(new Options()); }

    public static Result secure(Options o) {
        String nonce = Codec.b64url(Codec.random(16));
        Map<String, String> h = new LinkedHashMap<>();
        String csp;
        if (o.api) {
            csp = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
            h.put("Cache-Control", "no-store");
        } else {
            csp = "default-src 'self'; script-src 'nonce-" + nonce + "' 'strict-dynamic'; style-src 'self' 'nonce-" + nonce
                    + "'; img-src 'self' data:; font-src 'self'; connect-src 'self'"
                    + (o.extraConnectSrc.isEmpty() ? "" : " " + o.extraConnectSrc)
                    + "; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors " + o.frameAncestors
                    + "; upgrade-insecure-requests";
        }
        h.put("Content-Security-Policy", csp);
        if (o.hsts) {
            h.put("Strict-Transport-Security", "max-age=" + o.hstsMaxAge + "; includeSubDomains" + (o.hstsPreload ? "; preload" : ""));
        }
        h.put("X-Content-Type-Options", "nosniff");
        h.put("X-Frame-Options", "DENY");
        h.put("Referrer-Policy", "strict-origin-when-cross-origin");
        h.put("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
        h.put("Cross-Origin-Opener-Policy", "same-origin");
        h.put("Cross-Origin-Resource-Policy", "same-origin");
        return new Result(nonce, h);
    }
}
