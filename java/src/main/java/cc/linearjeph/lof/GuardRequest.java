package cc.linearjeph.lof;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Framework-neutral view of one HTTP request, as the guard needs it. Adapters (Servlet, Spring, your own)
 * build it; nothing here depends on a web framework. Header names are lower-cased.
 *
 * @param ip            the real client address (resolve X-Forwarded-For yourself, only from proxies you trust)
 * @param body          request body if you buffered it (may be null); only used for WAF inspection
 * @param contentLength declared length, or -1
 * @param country       ISO country from your CDN or geo lookup, or null if unknown
 * @param asn           autonomous system number, or null if unknown
 * @param accountId     authenticated account, used for per-account rate limits and assess
 * @param challengePassed true if the caller already verified a LOF challenge for this client
 * @param verifiedBot   true if the caller verified this is an allowed crawler (reverse DNS or signed agent)
 */
public record GuardRequest(String method, String path, Map<String, List<String>> query, Map<String, String> headers,
                           String ip, byte[] body, long contentLength, String country, Long asn, String accountId,
                           boolean challengePassed, boolean verifiedBot) {

    public String header(String name) { return headers == null ? null : headers.get(name.toLowerCase(Locale.ROOT)); }

    public String userAgent() {
        String ua = header("user-agent");
        return ua == null ? "" : ua;
    }

    public static Builder builder(String method, String path) { return new Builder(method, path); }

    /** Fluent builder; only method and path are required. */
    public static final class Builder {
        private final String method;
        private final String path;
        private Map<String, List<String>> query = new LinkedHashMap<>();
        private final Map<String, String> headers = new LinkedHashMap<>();
        private String ip = "";
        private byte[] body;
        private long contentLength = -1;
        private String country;
        private Long asn;
        private String accountId;
        private boolean challengePassed;
        private boolean verifiedBot;

        private Builder(String method, String path) {
            this.method = method == null ? "GET" : method.toUpperCase(Locale.ROOT);
            this.path = path == null ? "/" : path;
        }

        public Builder query(Map<String, List<String>> q) { query = q; return this; }

        public Builder header(String name, String value) { headers.put(name.toLowerCase(Locale.ROOT), value); return this; }

        public Builder ip(String v) { ip = v == null ? "" : v; return this; }

        public Builder body(byte[] b) { body = b; if (b != null && contentLength < 0) contentLength = b.length; return this; }

        public Builder contentLength(long n) { contentLength = n; return this; }

        public Builder country(String c) { country = c == null ? null : c.toUpperCase(Locale.ROOT); return this; }

        public Builder asn(Long a) { asn = a; return this; }

        public Builder accountId(String a) { accountId = a; return this; }

        public Builder challengePassed(boolean b) { challengePassed = b; return this; }

        public Builder verifiedBot(boolean b) { verifiedBot = b; return this; }

        public GuardRequest build() {
            return new GuardRequest(method, path, query, headers, ip, body, contentLength, country, asn, accountId,
                    challengePassed, verifiedBot);
        }
    }
}
