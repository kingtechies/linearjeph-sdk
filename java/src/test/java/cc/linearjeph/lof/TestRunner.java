package cc.linearjeph.lof;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/** Plain test runner (no framework). Usage: java -cp out cc.linearjeph.lof.TestRunner [vectors.json] */
public final class TestRunner {
    static int passed = 0;
    static final List<String> failures = new ArrayList<>();

    static void check(String name, boolean ok) {
        if (ok) passed++;
        else failures.add(name);
    }

    static void eq(String name, Object want, Object got) {
        boolean ok = want == null ? got == null : want.equals(got);
        if (!ok) failures.add(name + ": want <" + want + "> got <" + got + ">");
        else passed++;
    }

    interface Thrower { void run() throws Exception; }

    static void throwsOf(String name, Class<? extends Throwable> type, Thrower t) {
        try {
            t.run();
            failures.add(name + ": expected " + type.getSimpleName());
        } catch (Throwable e) {
            if (type.isInstance(e)) passed++;
            else failures.add(name + ": expected " + type.getSimpleName() + " got " + e);
        }
    }

    @SuppressWarnings("unchecked")
    static List<Object> list(Object o) { return (List<Object>) o; }

    @SuppressWarnings("unchecked")
    static Map<String, Object> map(Object o) { return (Map<String, Object>) o; }

    static String str(Object o) { return (String) o; }

    static long lng(Object o) { return ((Number) o).longValue(); }

    public static void main(String[] args) throws Exception {
        String text;
        if (args.length > 0) {
            text = Files.readString(Path.of(args[0]), StandardCharsets.UTF_8);
        } else {
            try (InputStream in = TestRunner.class.getResourceAsStream("/vectors.json")) {
                if (in == null) throw new IllegalStateException("vectors.json not on classpath");
                text = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            }
        }
        Map<String, Object> v = Json.readObject(text);
        eq("vectors version", "lof-vectors/1", v.get("version"));

        vectorTests(v);
        extraTests();
        jsonTests();
        cryptoTests(map(v.get("webhook")));
        clientTests();
        V2Tests.run();
        ProphecyTests.run();

        System.out.println("passed: " + passed + ", failed: " + failures.size());
        for (String f : failures) System.out.println("FAIL " + f);
        System.exit(failures.isEmpty() ? 0 : 1);
    }

    static void vectorTests(Map<String, Object> v) {
        for (Object o : list(v.get("tokenize"))) {
            Map<String, Object> c = map(o);
            String kind = str(c.get("kind")), val = str(c.get("value"));
            eq("normalize " + kind + " " + val, c.get("normalized"), Lof.normalize(kind, val));
            eq("tokenize " + kind + " " + val, c.get("token"), Lof.tokenize(kind, val));
        }
        for (Object o : list(v.get("tokenize_invalid"))) {
            Map<String, Object> c = map(o);
            String kind = str(c.get("kind")), val = str(c.get("value"));
            throwsOf("tokenize invalid " + kind + " " + val, IllegalArgumentException.class, () -> Lof.tokenize(kind, val));
        }
        for (Object o : list(v.get("mask"))) {
            Map<String, Object> c = map(o);
            eq("mask " + c.get("kind"), c.get("masked"), Lof.mask(str(c.get("kind")), str(c.get("value"))));
        }
        for (Object o : list(v.get("money_parse"))) {
            Map<String, Object> c = map(o);
            eq("money parse " + c.get("input"), lng(c.get("kobo")), Money.parse(str(c.get("input"))));
        }
        for (Object o : list(v.get("money_parse_invalid"))) {
            String in = str(o);
            throwsOf("money invalid '" + in + "'", IllegalArgumentException.class, () -> Money.parse(in));
        }
        for (Object o : list(v.get("money_format"))) {
            Map<String, Object> c = map(o);
            eq("money format " + c.get("kobo"), c.get("text"), Money.format(lng(c.get("kobo"))));
        }
        for (Object o : list(v.get("allocate"))) {
            Map<String, Object> c = map(o);
            List<Object> r = list(c.get("ratios"));
            long[] ratios = new long[r.size()];
            for (int i = 0; i < ratios.length; i++) ratios[i] = lng(r.get(i));
            List<Object> p = list(c.get("parts"));
            long[] want = new long[p.size()];
            for (int i = 0; i < want.length; i++) want[i] = lng(p.get(i));
            check("allocate " + c.get("total") + " " + Arrays.toString(ratios),
                    Arrays.equals(want, Money.allocate(lng(c.get("total")), ratios)));
        }
        for (Object o : list(v.get("fee_bps"))) {
            Map<String, Object> c = map(o);
            eq("fee_bps " + c.get("amount_kobo") + "@" + c.get("bps"), lng(c.get("fee_kobo")),
                    Money.feeBps(lng(c.get("amount_kobo")), lng(c.get("bps"))));
        }
        for (Object o : list(v.get("nuban"))) {
            Map<String, Object> c = map(o);
            eq("nuban " + c.get("bank_code") + " " + c.get("account"), c.get("valid"),
                    Nuban.valid(str(c.get("bank_code")), str(c.get("account"))));
        }
    }

    static void extraTests() {
        // ip canonicalisation
        eq("ip v6 full", "2001:db8::1", Lof.normalize("ip", "2001:0db8:0000:0000:0000:0000:0000:0001"));
        eq("ip v6 loopback", "::1", Lof.normalize("ip", "::1"));
        eq("ip v6 any", "::", Lof.normalize("ip", "0:0:0:0:0:0:0:0"));
        eq("ip v6 single zero not compressed", "1:0:2:3:4:5:6:7", Lof.normalize("ip", "1:0:2:3:4:5:6:7"));
        eq("ip v6 first longest run", "1::2:0:0:3:0", Lof.normalize("ip", "1:0:0:2:0:0:3:0"));
        eq("ip v6 embedded v4", "::ffff:102:304", Lof.normalize("ip", "::ffff:1.2.3.4"));
        throwsOf("ip leading zero", IllegalArgumentException.class, () -> Lof.normalize("ip", "01.2.3.4"));
        throwsOf("ip double ::", IllegalArgumentException.class, () -> Lof.normalize("ip", "1::2::3"));
        throwsOf("ip :::", IllegalArgumentException.class, () -> Lof.normalize("ip", ":::"));
        throwsOf("ip too many groups", IllegalArgumentException.class, () -> Lof.normalize("ip", "1:2:3:4:5:6:7:8:9"));
        throwsOf("ip zone id", IllegalArgumentException.class, () -> Lof.normalize("ip", "fe80::1%eth0"));
        // email rules
        eq("email plus then dots", "ab@gmail.com", Lof.normalize("email", "A.B+x@Gmail.com"));
        eq("email non-gmail keeps dots", "a.b@example.ng", Lof.normalize("email", "a.b+t@example.ng"));
        throwsOf("email two @", IllegalArgumentException.class, () -> Lof.normalize("email", "a@b@c.com"));
        throwsOf("email empty local", IllegalArgumentException.class, () -> Lof.normalize("email", "+x@c.com"));
        throwsOf("email no dot", IllegalArgumentException.class, () -> Lof.normalize("email", "a@localhost"));
        // phone, account, device
        eq("phone 9-prefix 10 digits", "2349031234567", Lof.normalize("phone", "9031234567"));
        throwsOf("phone 10 digits starting 6", IllegalArgumentException.class, () -> Lof.normalize("phone", "6031234567"));
        eq("account dash 3 digit", "000058:0123456789", Lof.normalize("account", "058-0123456789"));
        throwsOf("account two seps", IllegalArgumentException.class, () -> Lof.normalize("account", "058:012:3456789"));
        throwsOf("device 257 chars", IllegalArgumentException.class, () -> Lof.normalize("device", "x".repeat(257)));
        eq("device 256 chars ok", 256, Lof.normalize("device", "x".repeat(256)).length());
        throwsOf("unknown kind", IllegalArgumentException.class, () -> Lof.tokenize("dob", "1990"));
        // money overflow and edges
        throwsOf("add overflow", ArithmeticException.class, () -> Money.add(Long.MAX_VALUE, 1));
        throwsOf("sub overflow", ArithmeticException.class, () -> Money.sub(Long.MIN_VALUE, 1));
        throwsOf("mul overflow", ArithmeticException.class, () -> Money.mul(Long.MAX_VALUE, 2));
        throwsOf("fee overflow", ArithmeticException.class, () -> Money.feeBps(Long.MAX_VALUE, 10000));
        eq("add ok", 5L, Money.add(2, 3));
        eq("format min", "-92233720368547758.08", Money.format(Long.MIN_VALUE));
        eq("parse -0", 0L, Money.parse("-0"));
        eq("parse -0.05", -5L, Money.parse("-0.05"));
        throwsOf("parse 17 digits", IllegalArgumentException.class, () -> Money.parse("12345678901234567"));
        throwsOf("parse leading plus", IllegalArgumentException.class, () -> Money.parse("+1"));
        throwsOf("parse arabic digit", IllegalArgumentException.class, () -> Money.parse("\u0661"));
        throwsOf("parse null", IllegalArgumentException.class, () -> Money.parse(null));
        long[] a = Money.allocate(10, new long[] {1, 0, 1});
        check("allocate zero ratio", Arrays.equals(new long[] {5, 0, 5}, a));
        long[] big = Money.allocate(Long.MAX_VALUE, new long[] {1, 1, 1});
        eq("allocate big sum", Long.MAX_VALUE, big[0] + big[1] + big[2]);
        throwsOf("allocate all zero", IllegalArgumentException.class, () -> Money.allocate(5, new long[] {0, 0}));
        throwsOf("allocate negative", IllegalArgumentException.class, () -> Money.allocate(-5, new long[] {1}));
        // nuban
        eq("nuban check digit", 5, Nuban.checkDigit("058", "012345678"));
        throwsOf("nuban bad serial", IllegalArgumentException.class, () -> Nuban.checkDigit("058", "12"));
        eq("nuban non-digits", false, Nuban.valid("058", "01234567a5"));
        eq("nuban null", false, Nuban.valid("058", null));
    }

    static void jsonTests() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("s", "a\"b\\c\n\t\u0001\u00e9\u2028\ud83d\ude00");
        m.put("n", 250000L);
        m.put("neg", -799);
        m.put("max", Long.MAX_VALUE);
        m.put("d", 1.5);
        m.put("t", true);
        m.put("z", null);
        m.put("l", List.of(1, "x", List.of(), Map.of()));
        String out = Json.write(m);
        Map<String, Object> back = Json.readObject(out);
        eq("json roundtrip string", m.get("s"), back.get("s"));
        eq("json roundtrip long", 250000L, back.get("n"));
        eq("json roundtrip max long", Long.MAX_VALUE, back.get("max"));
        eq("json roundtrip double", 1.5, back.get("d"));
        eq("json roundtrip null", true, back.containsKey("z") && back.get("z") == null);
        eq("json no raw ctrl", false, out.contains("\n") || out.contains("\u0001"));
        eq("json read escapes", "A/\u00e9\ud83d\ude00", str(Json.read("\"\\u0041\\/\\u00e9\\ud83d\\ude00\"")));
        eq("json big int", new java.math.BigInteger("99999999999999999999"), Json.read("99999999999999999999"));
        eq("json exp is double", 1000.0, Json.read("1e3"));
        eq("json whitespace", 1L, Json.read(" \n 1 \t"));
        eq("json write order", "{\"b\":1,\"a\":2}", Json.write(new LinkedHashMap<>(Map.of("b", 1)) {{ put("a", 2); }}));
        for (String bad : new String[] {"", "{", "[1,]", "{\"a\":1,}", "01", "1.", "-", "\"abc", "\"\\x\"", "tru", "{'a':1}",
                "[1] 2", "\"a\nb\"", "{\"a\" 1}", "\"\\u12\"", "+1", ".5", "NaN"}) {
            throwsOf("json invalid " + bad.replace("\n", "\\n"), IllegalArgumentException.class, () -> Json.read(bad));
        }
        throwsOf("json NaN write", IllegalArgumentException.class, () -> Json.write(Double.NaN));
        throwsOf("json bad key", IllegalArgumentException.class, () -> Json.write(Map.of(1, 2)));
        throwsOf("json unsupported", IllegalArgumentException.class, () -> Json.write(new Object()));
        StringBuilder deep = new StringBuilder();
        for (int i = 0; i < 1000; i++) deep.append('[');
        throwsOf("json too deep", IllegalArgumentException.class, () -> Json.read(deep.toString()));
    }

    static void cryptoTests(Map<String, Object> w) {
        String secret = str(w.get("secret")), body = str(w.get("body")), header = str(w.get("header"));
        long now = lng(w.get("now")), tol = lng(w.get("tolerance_s"));
        eq("webhook valid", true, LofCrypto.verifyWebhook(secret, body, header, now, tol));
        eq("webhook default tolerance", true, LofCrypto.verifyWebhook(secret, body, header, now));
        eq("webhook tampered", false, LofCrypto.verifyWebhook(secret, str(w.get("tampered_body")), header, now, tol));
        eq("webhook expired", false, LofCrypto.verifyWebhook(secret, body, header, lng(w.get("expired_now")), tol));
        eq("webhook wrong secret", false, LofCrypto.verifyWebhook("other", body, header, now, tol));
        eq("webhook future skew", false, LofCrypto.verifyWebhook(secret, body, header, lng(w.get("timestamp")) - 301, tol));
        eq("webhook garbage header", false, LofCrypto.verifyWebhook(secret, body, "nonsense", now, tol));
        eq("webhook short sig", false, LofCrypto.verifyWebhook(secret, body, "t=" + w.get("timestamp") + ",v1=ab", now, tol));
        eq("webhook non-hex sig", false, LofCrypto.verifyWebhook(secret, body, "t=" + w.get("timestamp") + ",v1=zz", now, tol));
        eq("webhook sign roundtrip", header, LofCrypto.signWebhook(secret, body, lng(w.get("timestamp"))));

        String h = LofCrypto.hashPin("123456");
        check("pin format", h.startsWith("pbkdf2-sha256$600000$") && h.split("\\$").length == 4);
        eq("pin verify ok", true, LofCrypto.verifyPin("123456", h));
        eq("pin verify wrong", false, LofCrypto.verifyPin("123457", h));
        check("pin salts differ", !h.equals(LofCrypto.hashPin("123456")));
        eq("pin foreign scrypt", false, LofCrypto.verifyPin("123456", "scrypt$32768$8$1$AAAA$BBBB"));
        eq("pin garbage", false, LofCrypto.verifyPin("123456", "pbkdf2-sha256$x$y$z"));
        eq("pin huge iterations", false, LofCrypto.verifyPin("123456", "pbkdf2-sha256$2000000000$AAAA$BBBB"));
        eq("pin null", false, LofCrypto.verifyPin("1", null));
        // known PBKDF2-HMAC-SHA256 answer (RFC 7914 section 11): P="passwd", S="salt", c=1, dkLen=64 is for scrypt; use stored form
        String fixed = "pbkdf2-sha256$1$c2FsdA==$" + java.util.Base64.getEncoder().encodeToString(
                hexBytes("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"));
        eq("pbkdf2 rfc7914 vector", true, LofCrypto.verifyPin("passwd", fixed));

        byte[] key = new byte[32];
        Arrays.fill(key, (byte) 7);
        byte[] aad = "user:42".getBytes(StandardCharsets.UTF_8);
        String sealed = LofCrypto.seal(key, "secret kobo".getBytes(StandardCharsets.UTF_8), aad);
        check("seal prefix", sealed.startsWith("lofe1.") && sealed.split("\\.").length == 3);
        eq("open roundtrip", "secret kobo", new String(LofCrypto.open(key, sealed, aad), StandardCharsets.UTF_8));
        check("seal nonce unique", !sealed.equals(LofCrypto.seal(key, "secret kobo".getBytes(StandardCharsets.UTF_8), aad)));
        throwsOf("open wrong aad", LofException.class, () -> LofCrypto.open(key, sealed, "user:43".getBytes(StandardCharsets.UTF_8)));
        byte[] other = key.clone();
        other[0] ^= 1;
        throwsOf("open wrong key", LofException.class, () -> LofCrypto.open(other, sealed, aad));
        String[] parts = sealed.split("\\.");
        byte[] ct = java.util.Base64.getDecoder().decode(parts[2]);
        ct[0] ^= 1;
        String tampered = parts[0] + "." + parts[1] + "." + java.util.Base64.getEncoder().encodeToString(ct);
        throwsOf("open tampered", LofException.class, () -> LofCrypto.open(key, tampered, aad));
        throwsOf("open malformed", LofException.class, () -> LofCrypto.open(key, "nope", aad));
        throwsOf("seal short key", IllegalArgumentException.class, () -> LofCrypto.seal(new byte[16], new byte[1], null));
        String noAad = LofCrypto.seal(key, new byte[0], null);
        eq("empty plaintext no aad", 0, LofCrypto.open(key, noAad, null).length);
    }

    static byte[] hexBytes(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        return b;
    }

    static void clientTests() throws IOException {
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        List<Map<String, String>> seen = new CopyOnWriteArrayList<>();
        AtomicInteger flaky = new AtomicInteger();
        srv.createContext("/", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            Map<String, String> rec = new LinkedHashMap<>();
            rec.put("method", ex.getRequestMethod());
            rec.put("path", ex.getRequestURI().toString());
            rec.put("auth", String.valueOf(ex.getRequestHeaders().getFirst("Authorization")));
            rec.put("idem", String.valueOf(ex.getRequestHeaders().getFirst("Idempotency-Key")));
            rec.put("body", body);
            seen.add(rec);
            String path = ex.getRequestURI().getPath();
            int status = 200;
            String resp = "{\"ok\":true}";
            if (path.endsWith("/flaky")) {
                if (flaky.incrementAndGet() < 3) { status = 503; resp = "oops"; }
            } else if (path.endsWith("/ledger/sweeps")) {
                if (flaky.incrementAndGet() < 5) { status = 429; ex.getResponseHeaders().add("Retry-After", "0"); resp = "{}"; }
                else status = 201;
            } else if (path.endsWith("/overview")) {
                status = 402;
                resp = "{\"error\":{\"code\":\"plan_required\",\"message\":\"LOF plan required\"}}";
            } else if (path.endsWith("/policy") && ex.getRequestMethod().equals("GET")) {
                status = 400;
                resp = "{\"error\":{\"code\":\"bad\",\"message\":\"nope\"}}";
            } else if (path.endsWith("/posture") && ex.getRequestMethod().equals("GET")) {
                status = 500;
                resp = "<html>";
            }
            byte[] out = resp.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(status, out.length);
            ex.getResponseBody().write(out);
            ex.close();
        });
        srv.start();
        try {
            String base = "http://127.0.0.1:" + srv.getAddress().getPort() + "/";
            String key = "ljk_" + "test1234_" + "x".repeat(32);
            LofClient c = new LofClient(key, base).baseDelay(java.time.Duration.ofMillis(1)).maxRetries(5);

            Map<String, Object> req = new LinkedHashMap<>();
            req.put("event", "transfer");
            req.put("event_id", "evt-1");
            req.put("amount_kobo", 250000L);
            Map<String, Object> r = c.assess(req);
            eq("assess ok", true, r.get("ok"));
            Map<String, String> s = seen.get(seen.size() - 1);
            eq("assess path", "/api/v1/lof/assess", s.get("path"));
            eq("assess method", "POST", s.get("method"));
            eq("assess auth", "Bearer " + key, s.get("auth"));
            eq("assess idem from event_id", "evt-1", s.get("idem"));
            eq("assess body", "{\"event\":\"transfer\",\"event_id\":\"evt-1\",\"amount_kobo\":250000}", s.get("body"));

            c.status();
            s = seen.get(seen.size() - 1);
            eq("get has no idem key", "null", s.get("idem"));
            eq("get method", "GET", s.get("method"));

            c.outcome("asm_a/b c", "fraud");
            s = seen.get(seen.size() - 1);
            eq("outcome path encoded", "/api/v1/lof/assessments/asm_a%2Fb%20c/outcome", s.get("path"));
            check("outcome idem generated", s.get("idem").length() >= 32);

            c.assessments("deny", "login", 10, 20);
            eq("assessments query", "/api/v1/lof/assessments?decision=deny&event=login&limit=10&offset=20",
                    seen.get(seen.size() - 1).get("path"));
            c.assessments(null, null, 0, 0);
            eq("assessments no query", "/api/v1/lof/assessments", seen.get(seen.size() - 1).get("path"));

            Map<String, Object> ident = new LinkedHashMap<>();
            ident.put("kind", "bvn");
            ident.put("token", Lof.tokenize("bvn", "22212345678"));
            c.check(List.of(ident), List.of("102.89.33.7"));
            check("check body", seen.get(seen.size() - 1).get("body").contains("\"ips\":[\"102.89.33.7\"]"));
            check("check body has no raw bvn", !seen.get(seen.size() - 1).get("body").contains("22212345678"));

            c.report(new LinkedHashMap<>(Map.of("kind", "bvn")));
            eq("report path", "/api/v1/lof/consortium/reports", seen.get(seen.size() - 1).get("path"));
            c.reports();
            c.policyPut(new LinkedHashMap<>(Map.of("deny", 850)));
            eq("policy put method", "PUT", seen.get(seen.size() - 1).get("method"));
            c.ledger();
            c.ledgerSnapshot(new LinkedHashMap<>());
            eq("snapshot path", "/api/v1/lof/ledger/snapshots", seen.get(seen.size() - 1).get("path"));
            c.contest("bvn", "22212345678", "a@b.ng", "not me");
            eq("contest path", "/api/v1/lof/contest", seen.get(seen.size() - 1).get("path"));

            // retries: sweep gets 429 x4 then 201, same idempotency key each time
            int before = seen.size();
            Map<String, Object> sw = new LinkedHashMap<>();
            sw.put("reference", "swp-9");
            c.sweep(sw);
            List<Map<String, String>> sweepCalls = seen.subList(before, seen.size());
            eq("sweep attempts", 5, sweepCalls.size());
            boolean same = true;
            for (Map<String, String> m : sweepCalls) same &= "swp-9".equals(m.get("idem"));
            check("sweep same idem across retries", same);

            // error mapping
            try {
                c.overview();
                failures.add("overview should throw");
            } catch (LofException e) {
                eq("402 status", 402, e.status());
                eq("402 code", "plan_required", e.code());
                eq("402 message", "LOF plan required", e.getMessage());
            }
            before = seen.size();
            try {
                c.policyGet();
                failures.add("policy get should throw");
            } catch (LofException e) {
                eq("400 code", "bad", e.code());
            }
            eq("400 not retried", 1, seen.size() - before);
            try {
                new LofClient(key, base).maxRetries(1).baseDelay(java.time.Duration.ofMillis(1)).postureLatest();
                failures.add("500 should throw");
            } catch (LofException e) {
                eq("500 generic code", "http_500", e.code());
            }
        } finally {
            srv.stop(0);
        }
        throwsOf("http base url rejected", IllegalArgumentException.class, () -> new LofClient("ljk_x", "http://example.com"));
        throwsOf("empty key rejected", IllegalArgumentException.class, () -> new LofClient(" ", null));
        eq("default base ok", true, new LofClient("ljk_x") != null);
        // connection refused -> LofException after retries
        LofClient dead = new LofClient("ljk_x", "http://127.0.0.1:1").maxRetries(1).baseDelay(java.time.Duration.ofMillis(1));
        throwsOf("transport error", LofException.class, dead::status);
    }
}
