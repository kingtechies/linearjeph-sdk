package cc.linearjeph.prophecy;

import cc.linearjeph.lof.Json;
import cc.linearjeph.lof.LofException;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Server-side client for Prophecy: report, refresh, live and the oracle tools. It uses a project secret key
 * ({@code ljp_sk_...}). Never ship this class or the key in a browser, Android or other client app; it refuses to
 * start on Android.
 *
 * <p>Errors are {@link LofException} (status, code, message) and never contain the key or your input. Requests are
 * retried on 429, 5xx and network errors with exponential backoff, honouring {@code Retry-After}.
 */
public final class ProphecyClient {
    public static final String DEFAULT_BASE_URL = "https://linearjeph.cc";
    public static final String VERSION = "1.2.0";
    private static final String TOOLS_PATH = "oracle/tools";
    private static final DateTimeFormatter DATE_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ssxxx");

    private final String secretKey;
    private final String baseUrl;
    private final HttpClient http;
    private volatile int maxRetries = 3;
    private volatile Duration timeout = Duration.ofSeconds(15);
    private volatile Duration baseDelay = Duration.ofMillis(250);

    public ProphecyClient(String secretKey) { this(secretKey, null); }

    public ProphecyClient(String secretKey, String baseUrl) {
        if (System.getProperty("java.vm.vendor", "").contains("Android") || "Dalvik".equals(System.getProperty("java.vm.name"))) {
            throw new IllegalStateException("ProphecyClient is for servers only: a secret key must never ship in an app");
        }
        if (secretKey == null || secretKey.isBlank()) {
            throw new IllegalArgumentException("secret key required (LINEARJEPH_SECRET_KEY)");
        }
        String b = baseUrl == null || baseUrl.isBlank() ? DEFAULT_BASE_URL : baseUrl.trim();
        while (b.endsWith("/")) b = b.substring(0, b.length() - 1);
        URI u = URI.create(b);
        String host = u.getHost() == null ? "" : u.getHost();
        boolean local = host.equals("localhost") || host.equals("127.0.0.1") || host.equals("[::1]");
        if (!"https".equals(u.getScheme()) && !(local && "http".equals(u.getScheme()))) {
            throw new IllegalArgumentException("base url must be https (http is allowed for localhost only)");
        }
        this.secretKey = secretKey.trim();
        this.baseUrl = b;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
    }

    /** Reads LINEARJEPH_SECRET_KEY and optional LINEARJEPH_ENDPOINT. */
    public static ProphecyClient fromEnv() {
        return new ProphecyClient(System.getenv("LINEARJEPH_SECRET_KEY"), System.getenv("LINEARJEPH_ENDPOINT"));
    }

    public ProphecyClient maxRetries(int n) { this.maxRetries = Math.max(0, n); return this; }

    public ProphecyClient timeout(Duration d) { this.timeout = d; return this; }

    public ProphecyClient baseDelay(Duration d) { this.baseDelay = d; return this; }

    /** Latest report; a section name (for example "revenue") narrows it, null gives the whole report. */
    public Map<String, Object> report(String section) {
        String q = section == null || section.isEmpty() ? "" : "?section=" + URLEncoder.encode(section, StandardCharsets.UTF_8);
        return send("GET", "sdk/report" + q, null);
    }

    /** Queues a new report build. */
    public Map<String, Object> refresh() { return send("POST", "sdk/refresh", Map.of()); }

    /** Realtime counters. */
    public Map<String, Object> live() { return send("GET", "sdk/live", null); }

    /** Runs any oracle tool, including ones added after this release. See {@link ToolKeys}. */
    public OracleResult oracle(String tool, Map<String, ?> input) { return oracle(tool, input, false); }

    /**
     * As {@link #oracle(String, Map)}; {@code save} keeps the result in the project's history. LocalDate is sent as a
     * date; OffsetDateTime, ZonedDateTime and Instant as date and time.
     */
    public OracleResult oracle(String tool, Map<String, ?> input, boolean save) { return oracle(tool, input, save, null); }

    /**
     * As above with your own Idempotency-Key, sent only when {@code save} is true. Null makes a random one for the call;
     * either way retries reuse it.
     */
    public OracleResult oracle(String tool, Map<String, ?> input, boolean save, String idempotencyKey) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("tool", tool);
        body.put("input", input == null ? Map.of() : wire(input));
        if (save) body.put("save", true);
        return OracleResult.from(send("POST", "sdk/oracle", body, save ? idempotency(idempotencyKey) : null));
    }

    /** A question in everyday words. The answer suggests the tools to use, or asks what you mean. */
    public OracleResult ask(String question) { return ask(question, null); }

    /** As {@link #ask(String)}, suggesting only tools of these traditions. Do not log or store the list. */
    public OracleResult ask(String question, List<String> traditions) {
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("question", question);
        if (traditions != null && !traditions.isEmpty()) input.put("traditions", traditions);
        return oracle(ToolKeys.START_ASK, input);
    }

    /** {@code start.ask} with a topic picked from {@code start.topics}, in place of a question. */
    public OracleResult askTopic(String topic) { return oracle(ToolKeys.START_ASK, Map.of("topic", topic)); }

    /** The decision log: {@code {decisions, max}}. status: open, due, reviewed, dropped, or null for all. */
    public Map<String, Object> decisions(String status) {
        String q = status == null || status.isEmpty() ? "" : "?status=" + URLEncoder.encode(status, StandardCharsets.UTF_8);
        return send("GET", "sdk/decisions" + q, null);
    }

    public Map<String, Object> createDecision(Map<String, ?> decision) { return createDecision(decision, null); }

    /**
     * Saves a forecast to check later: {@code {decision, result}}. Fields: title, metric, low, likely, high and
     * optionally baseline, review_on (a LocalDate), probability (0-1), kill_value, note. The Idempotency-Key (yours, or
     * a random one) is reused on retries.
     */
    public Map<String, Object> createDecision(Map<String, ?> decision, String idempotencyKey) {
        return send("POST", "sdk/decisions", dayFields(decision), idempotency(idempotencyKey));
    }

    /** Changes actual, status (open, dropped, reviewed), review_on or note: {@code {decision}}. */
    public Map<String, Object> updateDecision(long id, Map<String, ?> changes) {
        if (id < 1) throw new IllegalArgumentException("decision id must be a positive whole number");
        return send("PATCH", "sdk/decisions/" + id, dayFields(changes));
    }

    private static Map<String, Object> dayFields(Map<String, ?> fields) {
        Map<String, Object> out = new LinkedHashMap<>(fields);
        Object day = out.get("review_on"); // a day, not a date and time
        if (day instanceof OffsetDateTime t) out.put("review_on", t.toLocalDate());
        else if (day instanceof ZonedDateTime t) out.put("review_on", t.toLocalDate());
        @SuppressWarnings("unchecked")
        Map<String, Object> wired = (Map<String, Object>) wire(out);
        return wired;
    }

    private static String idempotency(String own) {
        if (own == null) return java.util.UUID.randomUUID().toString();
        if (!own.matches("[!-~]{1,200}")) {
            throw new IllegalArgumentException("idempotency key must be 1 to 200 printable characters without spaces");
        }
        return own;
    }

    /** The public tool catalogue: version, groups and tools. No key is sent. */
    public Map<String, Object> oracleTools() { return send("GET", TOOLS_PATH, null); }

    private static Object wire(Object v) {
        if (v instanceof LocalDate d) return d.toString();
        if (v instanceof OffsetDateTime t) return DATE_TIME.format(t);
        if (v instanceof ZonedDateTime t) return DATE_TIME.format(t);
        if (v instanceof java.time.Instant t) return DATE_TIME.format(t.atOffset(java.time.ZoneOffset.UTC));
        if (v instanceof Map<?, ?> m) {
            Map<Object, Object> out = new LinkedHashMap<>();
            m.forEach((k, x) -> out.put(k, wire(x)));
            return out;
        }
        if (v instanceof Iterable<?> it) {
            List<Object> out = new ArrayList<>();
            it.forEach(x -> out.add(wire(x)));
            return out;
        }
        return v;
    }

    private Map<String, Object> send(String method, String path, Map<String, ?> body) {
        return send(method, path, body, null);
    }

    private Map<String, Object> send(String method, String path, Map<String, ?> body, String idempotencyKey) {
        String payload;
        try {
            payload = body == null ? null : Json.write(body);
        } catch (IllegalArgumentException e) { // the writer's message is about types, never pass values on
            throw new LofException(0, "invalid_input", "input cannot be encoded as JSON");
        }
        boolean publicPath = path.equals(TOOLS_PATH);
        URI uri = URI.create(baseUrl + "/api/v1/prophecy/" + path);
        int attempt = 0;
        while (true) {
            HttpRequest.Builder rb = HttpRequest.newBuilder(uri)
                    .timeout(timeout)
                    .header("Accept", "application/json")
                    .header("User-Agent", "linearjeph-prophecy-java/" + VERSION);
            if (!publicPath) rb.header("Authorization", "Bearer " + secretKey);
            if (idempotencyKey != null) rb.header("Idempotency-Key", idempotencyKey);
            if (payload != null) {
                rb.header("Content-Type", "application/json");
                rb.method(method, HttpRequest.BodyPublishers.ofString(payload));
            } else {
                rb.method(method, HttpRequest.BodyPublishers.noBody());
            }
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
            if (code >= 200 && code < 300) return parse(res.body());
            if ((code == 429 || code >= 500) && attempt < maxRetries) {
                pause(delay(attempt++, res.headers().firstValue("Retry-After").orElse(null)));
                continue;
            }
            throw toError(code, res.body());
        }
    }

    private static Map<String, Object> parse(String body) {
        try {
            return Json.readObject(body);
        } catch (IllegalArgumentException e) {
            throw new LofException(0, "bad_response", "response was not a JSON object");
        }
    }

    private static LofException toError(int status, String body) {
        String code = "http_" + status;
        String message = "request failed with status " + status;
        try {
            if (Json.readObject(body).get("error") instanceof Map<?, ?> e) {
                if (e.get("code") instanceof String s) code = s;
                if (e.get("message") instanceof String s) message = s;
            }
        } catch (IllegalArgumentException ignored) {
            // keep the generic error: a raw body could repeat the input
        }
        return new LofException(status, code, message);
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
        long capped = Math.min(baseDelay.toMillis() << Math.min(attempt, 6), 8000);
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
}
