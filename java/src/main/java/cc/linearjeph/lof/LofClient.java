package cc.linearjeph.lof;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Server-side client for the LOF API (section 3 of the contract). Use a {@code ljk_} key with scope
 * {@code lof}. Never ship this class or the key in a browser or mobile app.
 *
 * <p>Every write sends an {@code Idempotency-Key} (generated once per logical call and reused across
 * retries, or supplied by you). GETs and writes are retried on 429, 5xx and network errors with
 * exponential backoff, honouring {@code Retry-After}.
 */
public final class LofClient {
    public static final String DEFAULT_BASE_URL = "https://linearjeph.cc";
    public static final String VERSION = "1.2.0";

    private final String apiKey;
    private final String baseUrl;
    private final HttpClient http;
    private volatile int maxRetries = 3;
    private volatile Duration timeout = Duration.ofSeconds(15);
    private volatile Duration baseDelay = Duration.ofMillis(250);

    public LofClient(String apiKey) { this(apiKey, null); }

    public LofClient(String apiKey, String baseUrl) {
        if (apiKey == null || apiKey.isBlank()) throw new IllegalArgumentException("api key required (LJ_API_KEY)");
        String b = baseUrl == null || baseUrl.isBlank() ? DEFAULT_BASE_URL : baseUrl.trim();
        while (b.endsWith("/")) b = b.substring(0, b.length() - 1);
        URI u = URI.create(b);
        String host = u.getHost() == null ? "" : u.getHost();
        boolean local = host.equals("localhost") || host.equals("127.0.0.1") || host.equals("[::1]");
        if (!"https".equals(u.getScheme()) && !(local && "http".equals(u.getScheme()))) {
            throw new IllegalArgumentException("base url must be https (http is allowed for localhost only)");
        }
        this.apiKey = apiKey.trim();
        this.baseUrl = b;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
    }

    /** Reads LJ_API_KEY and optional LJ_BASE_URL. */
    public static LofClient fromEnv() {
        return new LofClient(System.getenv("LJ_API_KEY"), System.getenv("LJ_BASE_URL"));
    }

    public LofClient maxRetries(int n) { this.maxRetries = Math.max(0, n); return this; }

    public LofClient timeout(Duration d) { this.timeout = d; return this; }

    public LofClient baseDelay(Duration d) { this.baseDelay = d; return this; }

    // ---- section 3 endpoints ----

    public Map<String, Object> status() { return get("status"); }

    public Map<String, Object> overview() { return get("overview"); }

    public Map<String, Object> assess(Map<String, Object> request) { return assess(request, null); }

    /** The Idempotency-Key defaults to the request's event_id when present. */
    public Map<String, Object> assess(Map<String, Object> request, String idempotencyKey) {
        String key = idempotencyKey;
        if (key == null && request != null && request.get("event_id") instanceof String) {
            key = (String) request.get("event_id");
        }
        return write("POST", "assess", request, key);
    }

    /** outcome: fraud, legit, chargeback or mule. */
    public Map<String, Object> outcome(String assessmentId, String outcome) {
        return outcome(assessmentId, outcome, null);
    }

    public Map<String, Object> outcome(String assessmentId, String outcome, String idempotencyKey) {
        if (assessmentId == null || assessmentId.isEmpty()) throw new IllegalArgumentException("assessment id required");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("outcome", outcome);
        return write("POST", "assessments/" + enc(assessmentId) + "/outcome", body, idempotencyKey);
    }

    /** Any argument may be null/0 to skip it. */
    public Map<String, Object> assessments(String decision, String event, int limit, int offset) {
        StringBuilder q = new StringBuilder();
        if (decision != null) q.append("&decision=").append(enc(decision));
        if (event != null) q.append("&event=").append(enc(event));
        if (limit > 0) q.append("&limit=").append(limit);
        if (offset > 0) q.append("&offset=").append(offset);
        return get("assessments" + (q.length() > 0 ? "?" + q.substring(1) : ""));
    }

    /** identifiers: [{kind, token}]. ips: raw IP strings. Never send raw BVN, phone or email. */
    public Map<String, Object> check(List<Map<String, Object>> identifiers, List<String> ips) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("identifiers", identifiers == null ? List.of() : identifiers);
        body.put("ips", ips == null ? List.of() : ips);
        return write("POST", "consortium/check", body, null);
    }

    /** Body: kind, token or ip, category, description, evidence_refs, occurred_at. Returns 201 body. */
    public Map<String, Object> report(Map<String, Object> report) { return report(report, null); }

    public Map<String, Object> report(Map<String, Object> report, String idempotencyKey) {
        return write("POST", "consortium/reports", report, idempotencyKey);
    }

    public Map<String, Object> reports() { return get("consortium/reports"); }

    public Map<String, Object> policyGet() { return get("policy"); }

    public Map<String, Object> policyPut(Map<String, Object> policy) {
        return write("PUT", "policy", policy, null);
    }

    /** Sends a lof.manifest/1 document (never source code). */
    public Map<String, Object> posture(Map<String, Object> manifest) {
        return write("POST", "posture", manifest, null);
    }

    public Map<String, Object> postureLatest() { return get("posture"); }

    /** Body: as_of, accounts:[{ref,kind,balance_kobo}], bank_balance_kobo, tolerance_kobo. */
    public Map<String, Object> ledgerSnapshot(Map<String, Object> snapshot) {
        return ledgerSnapshot(snapshot, null);
    }

    public Map<String, Object> ledgerSnapshot(Map<String, Object> snapshot, String idempotencyKey) {
        return write("POST", "ledger/snapshots", snapshot, idempotencyKey);
    }

    /** Body: from_ref, to_ref, amount_kobo, at, reference. The reference doubles as the default idempotency key. */
    public Map<String, Object> sweep(Map<String, Object> sweep) { return sweep(sweep, null); }

    public Map<String, Object> sweep(Map<String, Object> sweep, String idempotencyKey) {
        String key = idempotencyKey;
        if (key == null && sweep != null && sweep.get("reference") instanceof String) {
            key = (String) sweep.get("reference");
        }
        return write("POST", "ledger/sweeps", sweep, key);
    }

    public Map<String, Object> ledger() { return get("ledger"); }

    /** Public endpoint (no key needed, 5/hour/IP): a person contests a consortium listing. */
    public Map<String, Object> contest(String kind, String value, String email, String statement) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("kind", kind);
        body.put("value", value);
        body.put("email", email);
        body.put("statement", statement);
        return write("POST", "contest", body, null);
    }

    // ---- v2 endpoints (CONTRACT-v2 section F) ----
    // Namespaced like the other SDKs: lof.cases().list(...), lof.vault().tokenize(...), and so on.
    // Consortium reports keep the v1 name reports(); regulatory drafts live under reportDrafts().

    private static String qs(Object... kv) {
        StringBuilder q = new StringBuilder();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            Object v = kv[i + 1];
            if (v == null || (v instanceof Number && ((Number) v).longValue() <= 0) || "".equals(v)) continue;
            q.append(q.length() == 0 ? "?" : "&").append(kv[i]).append('=').append(enc(String.valueOf(v)));
        }
        return q.toString();
    }

    private static Map<String, Object> body(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) if (kv[i + 1] != null) m.put((String) kv[i], kv[i + 1]);
        return m;
    }

    private static String id(String id, String what) {
        if (id == null || id.isEmpty()) throw new IllegalArgumentException(what + " required");
        return enc(id);
    }

    private Map<String, Object> delete(String path) { return send("DELETE", path, null, UUID.randomUUID().toString()); }

    public Cases cases() { return new Cases(); }

    public ReportDrafts reportDrafts() { return new ReportDrafts(); }

    public Webhooks webhooks() { return new Webhooks(); }

    public ScreenLists screenLists() { return new ScreenLists(); }

    public Vault vault() { return new Vault(); }

    public Audit audit() { return new Audit(); }

    public Rules rules() { return new Rules(); }

    /** Case management: cases open automatically on review and deny decisions. */
    public final class Cases {
        private Cases() {}

        /** status: open, assigned or resolved (null for all). */
        public Map<String, Object> list(String status, int limit, int offset) {
            return LofClient.this.get("cases" + qs("status", status, "limit", limit, "offset", offset));
        }

        public Map<String, Object> get(String caseId) { return LofClient.this.get("cases/" + id(caseId, "case id")); }

        public Map<String, Object> assign(String caseId, String assigneeEmail) {
            return write("POST", "cases/" + id(caseId, "case id") + "/assign", body("assignee_email", assigneeEmail), null);
        }

        public Map<String, Object> note(String caseId, String text) {
            return write("POST", "cases/" + id(caseId, "case id") + "/notes", body("text", text), null);
        }

        /** resolution: confirmed_fraud, false_positive or escalated. category only matters with reportToConsortium. */
        public Map<String, Object> resolve(String caseId, String resolution, String note, boolean reportToConsortium,
                                           String category) {
            Map<String, Object> b = body("resolution", resolution, "note", note, "category", category);
            if (reportToConsortium) b.put("report_to_consortium", Boolean.TRUE);
            return write("POST", "cases/" + id(caseId, "case id") + "/resolve", b, null);
        }
    }

    /** Regulatory report drafts for your compliance officer. Drafts only: file through your own goAML account. */
    public final class ReportDrafts {
        private ReportDrafts() {}

        public Map<String, Object> str(List<String> caseIds, String narrative) {
            return write("POST", "reports/str", body("case_ids", caseIds, "narrative", narrative), null);
        }

        /** from and to are ISO dates. */
        public Map<String, Object> ctr(String from, String to) {
            return write("POST", "reports/ctr", body("from", from, "to", to), null);
        }

        public Map<String, Object> list() { return LofClient.this.get("reports"); }

        /** format: json, csv or xml. Returns the file text. */
        public String download(String reportId, String format) {
            if (!"json".equals(format) && !"csv".equals(format) && !"xml".equals(format)) {
                throw new IllegalArgumentException("format must be json, csv or xml");
            }
            return exchange("GET", "reports/" + id(reportId, "report id") + "/download?format=" + format, null, null,
                    Map.of("Accept", "*/*"), false).body();
        }
    }

    /** Outgoing webhooks. The secret (whsec_...) is shown once, in the create response. */
    public final class Webhooks {
        private Webhooks() {}

        public Map<String, Object> list() { return LofClient.this.get("webhooks"); }

        public Map<String, Object> create(String url, List<String> events) {
            return write("POST", "webhooks", body("url", url, "events", events), null);
        }

        public Map<String, Object> delete(String webhookId) { return LofClient.this.delete("webhooks/" + id(webhookId, "webhook id")); }

        public Map<String, Object> test(String webhookId) {
            return write("POST", "webhooks/" + id(webhookId, "webhook id") + "/test", null, null);
        }

        public Map<String, Object> deliveries(String webhookId) {
            return LofClient.this.get("webhooks/" + id(webhookId, "webhook id") + "/deliveries");
        }

        /** Local check of the {@code LOF-Signature} header; alias of {@link LofCrypto#verifyWebhook}. */
        public boolean verify(String secret, String body, String header, long nowUnix) {
            return LofCrypto.verifyWebhook(secret, body, header, nowUnix);
        }
    }

    /** Sanctions screening. kind is person or entity; dob, country and threshold are optional (threshold null = 85). */
    public Map<String, Object> screen(String name, String kind, String dob, String country, Integer threshold) {
        if (name == null || name.isBlank()) throw new IllegalArgumentException("name required");
        return write("POST", "screen", body("name", name, "kind", kind, "dob", dob, "country", country, "threshold", threshold), null);
    }

    public Map<String, Object> screenStatus() { return get("screen/status"); }

    /** Your own screening lists. */
    public final class ScreenLists {
        private ScreenLists() {}

        public Map<String, Object> list() { return LofClient.this.get("screen/lists"); }

        /** entries: [{name, dob?, note?}]. */
        public Map<String, Object> create(String name, List<Map<String, Object>> entries) {
            return write("POST", "screen/lists", body("name", name, "entries", entries), null);
        }

        public Map<String, Object> delete(String listId) { return LofClient.this.delete("screen/lists/" + id(listId, "list id")); }
    }

    /** Tokenization vault. Raw values go to the vault over TLS; detokenize needs a key with the lof_vault scope. */
    public final class Vault {
        private Vault() {}

        public Map<String, Object> tokenize(String kind, String value) {
            return write("POST", "vault/tokenize", body("kind", kind, "value", value), null);
        }

        public Map<String, Object> detokenize(String token, String reason) {
            if (reason == null || reason.isBlank()) throw new IllegalArgumentException("a reason is required (it is audited)");
            return write("POST", "vault/detokenize", body("token", token, "reason", reason), null);
        }

        /** Crypto-erases one value. */
        public Map<String, Object> delete(String token) { return LofClient.this.delete("vault/" + id(token, "token")); }

        public Map<String, Object> stats() { return LofClient.this.get("vault/stats"); }
    }

    /** Tamper-evident audit log. Verify locally with {@link AuditChain#verifyChain}. */
    public final class Audit {
        private Audit() {}

        /** at is unix seconds (null = server time). */
        public Map<String, Object> append(String actor, String action, String target, Map<String, Object> data, Long at) {
            return write("POST", "audit/events", body("actor", actor, "action", action, "target", target,
                    "data", data == null ? new LinkedHashMap<String, Object>() : data, "at", at), null);
        }

        public Map<String, Object> list(long fromSeq, int limit) {
            return LofClient.this.get("audit/events" + qs("from_seq", fromSeq, "limit", limit));
        }

        /** Server-side verification: {ok, head_seq, head_hash, first_bad_seq}. */
        public Map<String, Object> verify() { return LofClient.this.get("audit/verify"); }

        /** JSON lines from fromSeq on; feed each parsed line to {@link AuditChain#verifyChain}. */
        public String export(long fromSeq) {
            return exchange("GET", "audit/export" + qs("from_seq", fromSeq), null, null, Map.of("Accept", "*/*"), false).body();
        }

        public AuditChain.Verification verifyChain(List<Map<String, Object>> events) { return AuditChain.verifyChain(events); }
    }

    /** Custom rules (safe JSONLogic subset, evaluated server side). */
    public final class Rules {
        private Rules() {}

        public Map<String, Object> list() { return LofClient.this.get("rules"); }

        /** rule: {name, when, then, enabled}. */
        public Map<String, Object> create(Map<String, Object> rule) { return write("POST", "rules", rule, null); }

        public Map<String, Object> update(String ruleId, Map<String, Object> rule) {
            return write("PUT", "rules/" + id(ruleId, "rule id"), rule, null);
        }

        public Map<String, Object> delete(String ruleId) { return LofClient.this.delete("rules/" + id(ruleId, "rule id")); }

        /** Dry run: what would this rule do to this assess request. */
        public Map<String, Object> test(Map<String, Object> rule, Map<String, Object> request) {
            return write("POST", "rules/test", body("rule", rule, "request", request), null);
        }
    }

    // ---- per-endpoint firewall (sections O and R) ----

    /** Creates the org bundle key. It is returned once; store it in your secret manager. */
    public Map<String, Object> createBundleKey() { return write("POST", "net/bundle-key", null, null); }

    /** Conditional fetch of the signed policy bundle. status 304 means your cached copy is current. */
    public Raw policyBundle(String etag) {
        Map<String, String> extra = etag == null || etag.isEmpty() ? null : Map.of("If-None-Match", etag);
        return exchange("GET", "net/policy-bundle", null, null, extra, true);
    }

    /** Reports request outcomes for probe detection: [{ip, path, status, ua, at}], at most 500 per call. */
    public Map<String, Object> netEvents(List<Map<String, Object>> events) {
        if (events.size() > 500) throw new IllegalArgumentException("at most 500 events per batch");
        return write("POST", "net/events", body("events", events), null);
    }

    public Map<String, Object> netBlocks() { return get("net/blocks"); }

    // ---- transport ----

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private Map<String, Object> get(String path) {
        return send("GET", path, null, null);
    }

    private Map<String, Object> write(String method, String path, Object body, String idempotencyKey) {
        String key = idempotencyKey == null || idempotencyKey.isEmpty() ? UUID.randomUUID().toString() : idempotencyKey;
        return send(method, path, body == null ? new LinkedHashMap<String, Object>() : body, key);
    }

    private Map<String, Object> send(String method, String path, Object body, String idemKey) {
        Raw raw = exchange(method, path, body, idemKey, null, false);
        return parseBody(raw.body());
    }

    /** A raw HTTP answer, for endpoints that return text (exports, downloads) or need response headers. */
    public static final class Raw {
        private final int status;
        private final Map<String, String> headers;
        private final String body;

        Raw(int status, Map<String, String> headers, String body) {
            this.status = status;
            this.headers = headers;
            this.body = body;
        }

        public int status() { return status; }

        /** Header lookup, case-insensitive; null when absent. */
        public String header(String name) { return headers.get(name.toLowerCase(java.util.Locale.ROOT)); }

        public String body() { return body; }
    }

    private Raw exchange(String method, String path, Object body, String idemKey, Map<String, String> extra, boolean allow304) {
        String payload = body == null ? null : Json.write(body);
        URI uri = URI.create(baseUrl + "/api/v1/lof/" + path);
        int attempt = 0;
        while (true) {
            HttpRequest.Builder rb = HttpRequest.newBuilder(uri)
                    .timeout(timeout)
                    .header("Authorization", "Bearer " + apiKey)
                    .header("Accept", "application/json")
                    .header("User-Agent", "linearjeph-lof-java/" + VERSION);
            if (payload != null) {
                rb.header("Content-Type", "application/json");
                rb.method(method, HttpRequest.BodyPublishers.ofString(payload));
            } else {
                rb.method(method, HttpRequest.BodyPublishers.noBody());
            }
            if (idemKey != null) rb.header("Idempotency-Key", idemKey);
            if (extra != null) for (Map.Entry<String, String> h : extra.entrySet()) rb.header(h.getKey(), h.getValue());

            HttpResponse<String> res;
            try {
                res = http.send(rb.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            } catch (IOException e) {
                if (attempt < maxRetries) {
                    pause(delay(attempt++, null));
                    continue;
                }
                throw new LofException("request failed: " + e.getClass().getSimpleName(), e);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new LofException("request interrupted", e);
            }
            int code = res.statusCode();
            if ((code >= 200 && code < 300) || (allow304 && code == 304)) {
                Map<String, String> hs = new java.util.HashMap<>();
                res.headers().map().forEach((k, v) -> {
                    if (!v.isEmpty()) hs.put(k.toLowerCase(java.util.Locale.ROOT), v.get(0));
                });
                return new Raw(code, hs, res.body());
            }
            if ((code == 429 || code >= 500) && attempt < maxRetries) {
                pause(delay(attempt++, res.headers().firstValue("Retry-After").orElse(null)));
                continue;
            }
            throw toError(code, res.body());
        }
    }

    private Duration delay(int attempt, String retryAfter) {
        if (retryAfter != null) {
            try {
                long s = Long.parseLong(retryAfter.trim());
                if (s >= 0) return Duration.ofSeconds(Math.min(s, 30));
            } catch (NumberFormatException ignored) {
                // fall through to backoff
            }
        }
        long base = baseDelay.toMillis() << Math.min(attempt, 6);
        long capped = Math.min(base, 8000);
        return Duration.ofMillis(capped / 2 + ThreadLocalRandom.current().nextLong(capped / 2 + 1));
    }

    private static void pause(Duration d) {
        try {
            Thread.sleep(d.toMillis());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LofException("interrupted", e);
        }
    }

    private static Map<String, Object> parseBody(String body) {
        if (body == null || body.isBlank()) return new LinkedHashMap<>();
        try {
            Object v = Json.read(body);
            if (v instanceof List) {
                Map<String, Object> wrap = new LinkedHashMap<>();
                wrap.put("results", v);
                return wrap;
            }
            if (!(v instanceof Map)) throw new IllegalArgumentException("not an object");
            @SuppressWarnings("unchecked")
            Map<String, Object> m = (Map<String, Object>) v;
            return m;
        } catch (IllegalArgumentException e) {
            throw new LofException(0, "bad_response", "response was not a JSON object");
        }
    }

    @SuppressWarnings("unchecked")
    private static LofException toError(int status, String body) {
        String code = "http_" + status;
        String message = "request failed with status " + status;
        try {
            Object o = Json.read(body);
            if (o instanceof Map && ((Map<String, Object>) o).get("error") instanceof Map) {
                Map<String, Object> e = (Map<String, Object>) ((Map<String, Object>) o).get("error");
                if (e.get("code") instanceof String) code = (String) e.get("code");
                if (e.get("message") instanceof String) message = (String) e.get("message");
            }
        } catch (RuntimeException ignored) {
            // keep the generic error
        }
        return new LofException(status, code, message);
    }
}
