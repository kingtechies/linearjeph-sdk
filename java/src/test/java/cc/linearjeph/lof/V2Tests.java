package cc.linearjeph.lof;

import static cc.linearjeph.lof.TestRunner.check;
import static cc.linearjeph.lof.TestRunner.eq;
import static cc.linearjeph.lof.TestRunner.throwsOf;

import com.sun.net.httpserver.HttpServer;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import javax.crypto.spec.SecretKeySpec;

/** v2 tests: audit chain, JWT and friends, hardening helpers, policy bundle, guard, v2 client, extras. */
final class V2Tests {
    private V2Tests() {}

    static final String SECRET32 = "0123456789abcdef0123456789abcdef";
    static final byte[] SECRET = SECRET32.getBytes(StandardCharsets.UTF_8);
    static final String BUNDLE_KEY = "lofbk_" + "A".repeat(43);

    static void run() throws Exception {
        canonicalTests();
        auditTests();
        jwtTests();
        sessionTests();
        cookieTests();
        refreshTests();
        csrfNonceSigningTests();
        headerTests();
        wafTests();
        urlTests();
        bundleTests();
        guardTests();
        clientV2Tests();
        bundleSourceTests();
        extrasTests();
        VectorsV2Tests.run();
    }

    static Map<String, Object> obj(String json) { return Json.readObject(json); }

    // ---------------------------------------------------------------- canonical + audit

    static void canonicalTests() {
        eq("canon sorted no spaces", "{\"a\":1,\"b\":[true,null,\"x\"]}", Canonical.json(obj("{\"b\":[true,null,\"x\"],\"a\":1}")));
        eq("canon nested sort", "{\"a\":{\"x\":1,\"y\":2}}", Canonical.json(obj("{\"a\":{\"y\":2,\"x\":1}}")));
        eq("canon non-ascii raw and code point order",
                "{\"a\":\"café 😀\",\"z\":[1,{\"a\":true,\"b\":null}],\"～\":1,\"😀\":2}",
                Canonical.json(obj("{\"😀\":2,\"～\":1,\"z\":[1,{\"b\":null,\"a\":true}],\"a\":\"café 😀\"}")));
        eq("canon control escape", "\"a\\u001fb\\n\"", Canonical.json("a\u001fb\n"));
        throwsOf("canon rejects floats", IllegalArgumentException.class, () -> Canonical.json(Map.of("a", 1.5)));
        throwsOf("canon rejects doubles even whole", IllegalArgumentException.class, () -> Canonical.json(List.of(2.0)));
    }

    static List<Map<String, Object>> vectorChain() {
        List<Map<String, Object>> evs = new ArrayList<>();
        Map<String, Object> e1 = AuditChain.next(null, 1700000000L, "u1", "login", "acct", null);
        Map<String, Object> d2 = new LinkedHashMap<>();
        d2.put("from", 100000L);
        d2.put("to", 500000L);
        Map<String, Object> e2 = AuditChain.next(e1, 1700000060L, "admin", "limit_change", "cus_42", d2);
        Map<String, Object> d3 = new LinkedHashMap<>();
        d3.put("reason", "café ₦");
        d3.put("ok", Boolean.TRUE);
        Map<String, Object> e3 = AuditChain.next(e2, 1700000120L, "ops", "pnd_set", "cus_42", d3);
        evs.add(e1);
        evs.add(e2);
        evs.add(e3);
        return evs;
    }

    static void auditTests() {
        List<Map<String, Object>> evs = vectorChain();
        // hashes computed independently with Python (sha256 over prev + "\n" + canonical json)
        eq("audit hash 1", "d0e5e4628f3a894abf66fee77a34465ea7a07894c47d871286e26ce7a3bdf590", evs.get(0).get("hash"));
        eq("audit hash 2", "0530957d8584453e8b89b6aa72d35a983c97896a20b263ff582acef7cc2b3eaa", evs.get(1).get("hash"));
        eq("audit hash 3", "3e797056f867cff3b9832b72c3e9ab7884b4cc6d33cd16adda259c2db03079a0", evs.get(2).get("hash"));
        eq("audit genesis prev", "0".repeat(64), evs.get(0).get("prev_hash"));
        AuditChain.Verification v = AuditChain.verifyChain(evs);
        eq("audit chain ok", true, v.ok);
        eq("audit head seq", 3L, v.headSeq);
        eq("audit head hash", "3e797056f867cff3b9832b72c3e9ab7884b4cc6d33cd16adda259c2db03079a0", v.headHash);
        // round trip through JSON like an export would
        List<Map<String, Object>> parsed = new ArrayList<>();
        for (Map<String, Object> e : evs) parsed.add(obj(Json.write(e)));
        eq("audit chain ok after json roundtrip", true, AuditChain.verifyChain(parsed).ok);

        List<Map<String, Object>> tampered = new ArrayList<>();
        for (Map<String, Object> e : parsed) tampered.add(new LinkedHashMap<>(e));
        tampered.get(1).put("actor", "mallory");
        AuditChain.Verification bad = AuditChain.verifyChain(tampered);
        eq("audit tamper detected", false, bad.ok);
        eq("audit first bad seq", 2L, bad.firstBadSeq);
        List<Map<String, Object>> gap = new ArrayList<>(parsed);
        gap.remove(1);
        eq("audit missing event detected", false, AuditChain.verifyChain(gap).ok);
        eq("audit missing event first bad", 3L, AuditChain.verifyChain(gap).firstBadSeq);
        eq("audit empty chain ok", true, AuditChain.verifyChain(new ArrayList<>()).ok);
        eq("audit from middle", true, AuditChain.verifyChain(parsed.subList(1, 3), (String) parsed.get(0).get("hash"), 2).ok);
    }

    // ---------------------------------------------------------------- jwt

    static String forge(String headerJson, String payloadJson, byte[] sig) {
        return Codec.b64url(headerJson.getBytes(StandardCharsets.UTF_8)) + "." + Codec.b64url(payloadJson.getBytes(StandardCharsets.UTF_8))
                + "." + Codec.b64url(sig);
    }

    static String jwtReason(Jwt.Keys k, Jwt.Options o, String token) {
        try {
            Jwt.verify(token, k, o);
            return "accepted";
        } catch (Jwt.JwtException e) {
            return e.reason();
        }
    }

    static void jwtTests() throws Exception {
        SecretKeySpec hs = new SecretKeySpec(SECRET, "HmacSHA256");
        Jwt.Keys hsKeys = Jwt.Keys.of(hs);
        AtomicLong clock = new AtomicLong(1_800_000_000L);
        Jwt.Options hsOpts = new Jwt.Options().algorithms("HS256").clock(clock::get);

        String pyToken = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1MSIsImV4cCI6NDEwMjQ0NDgwMH0.LPMhLh8iZ20OMNoHXlbT0_7kS2pbOOktAqFPSbywQjc";
        eq("jwt python-made HS256 verifies", "u1", Jwt.verify(pyToken, hsKeys, hsOpts).get("sub"));
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("sub", "u1");
        claims.put("exp", 4102444800L);
        eq("jwt sign matches python bytes", pyToken, Jwt.sign("HS256", claims, hs, null));

        String good = Jwt.sign("HS256", claims, hs, "k1");
        eq("jwt roundtrip", "accepted", jwtReason(hsKeys, hsOpts, good));
        String[] p = good.split("\\.");
        eq("jwt bad signature", "bad_signature", jwtReason(hsKeys, hsOpts, p[0] + "." + p[1] + "." + Codec.b64url(new byte[32])));
        String tamperedPayload = Codec.b64url("{\"sub\":\"admin\",\"exp\":4102444800}".getBytes(StandardCharsets.UTF_8));
        eq("jwt tampered payload", "bad_signature", jwtReason(hsKeys, hsOpts, p[0] + "." + tamperedPayload + "." + p[2]));

        // alg none in every spelling
        for (String none : new String[] {"none", "None", "NONE"}) {
            String t = forge("{\"alg\":\"" + none + "\"}", "{\"sub\":\"u1\",\"exp\":4102444800}", new byte[] {1});
            check("jwt alg " + none + " rejected", !jwtReason(hsKeys, hsOpts, t).equals("accepted"));
        }
        eq("jwt none with empty sig", "alg_not_allowed", jwtReason(hsKeys, hsOpts,
                Codec.b64url("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8)) + "."
                        + Codec.b64url("{\"sub\":\"u1\"}".getBytes(StandardCharsets.UTF_8)) + "."));
        throwsOf("jwt allowlist refuses none", IllegalArgumentException.class, () -> new Jwt.Options().algorithms("none"));
        throwsOf("jwt allowlist refuses unknown alg", IllegalArgumentException.class, () -> new Jwt.Options().algorithms("HS512"));
        throwsOf("jwt allowlist required", IllegalArgumentException.class, () -> Jwt.verify(good, hsKeys, new Jwt.Options()));
        eq("jwt alg not in allowlist", "alg_not_allowed", jwtReason(hsKeys, new Jwt.Options().algorithms("RS256").clock(clock::get), good));

        // crit, size, shape
        eq("jwt crit rejected", "crit_not_supported", jwtReason(hsKeys, hsOpts, forge(
                "{\"alg\":\"HS256\",\"crit\":[\"exp\"],\"exp\":1}", "{\"exp\":4102444800}", new byte[32])));
        eq("jwt oversized", "too_large", jwtReason(hsKeys, hsOpts, "a".repeat(Jwt.MAX_TOKEN_CHARS + 1)));
        eq("jwt two parts", "malformed", jwtReason(hsKeys, hsOpts, "abc.def"));
        eq("jwt non base64", "malformed", jwtReason(hsKeys, hsOpts, "a$b.c.d"));
        eq("jwt empty", "empty", jwtReason(hsKeys, hsOpts, ""));

        // claims
        Map<String, Object> c2 = new LinkedHashMap<>();
        c2.put("exp", 1_800_000_000L - 1);
        eq("jwt expired", "expired", jwtReason(hsKeys, hsOpts, Jwt.sign("HS256", c2, hs, null)));
        c2.put("exp", 1_800_000_000L);
        eq("jwt exp == now is expired", "expired", jwtReason(hsKeys, hsOpts, Jwt.sign("HS256", c2, hs, null)));
        eq("jwt leeway rescues", "accepted", jwtReason(hsKeys, new Jwt.Options().algorithms("HS256").leeway(30).clock(clock::get), Jwt.sign("HS256", c2, hs, null)));
        throwsOf("jwt leeway over 60 refused", IllegalArgumentException.class, () -> new Jwt.Options().leeway(61));
        Map<String, Object> c3 = new LinkedHashMap<>();
        c3.put("sub", "x");
        eq("jwt exp required", "exp_missing", jwtReason(hsKeys, hsOpts, Jwt.sign("HS256", c3, hs, null)));
        eq("jwt exp optional when allowed", "accepted", jwtReason(hsKeys, new Jwt.Options().algorithms("HS256").requireExp(false).clock(clock::get), Jwt.sign("HS256", c3, hs, null)));
        c3.put("exp", 4102444800L);
        c3.put("nbf", 1_800_000_100L);
        eq("jwt nbf in future", "not_yet_valid", jwtReason(hsKeys, hsOpts, Jwt.sign("HS256", c3, hs, null)));
        Map<String, Object> c4 = new LinkedHashMap<>();
        c4.put("exp", 4102444800L);
        c4.put("iss", "https://linearjeph.cc");
        c4.put("aud", List.of("api", "web"));
        c4.put("iat", 1_800_000_000L - 600);
        String t4 = Jwt.sign("HS256", c4, hs, null);
        eq("jwt issuer ok", "accepted", jwtReason(hsKeys, new Jwt.Options().algorithms("HS256").issuer("https://linearjeph.cc").clock(clock::get), t4));
        eq("jwt issuer wrong", "bad_issuer", jwtReason(hsKeys, new Jwt.Options().algorithms("HS256").issuer("https://evil").clock(clock::get), t4));
        eq("jwt audience list ok", "accepted", jwtReason(hsKeys, new Jwt.Options().algorithms("HS256").audience("web").clock(clock::get), t4));
        eq("jwt audience wrong", "bad_audience", jwtReason(hsKeys, new Jwt.Options().algorithms("HS256").audience("mobile").clock(clock::get), t4));
        eq("jwt max age ok", "accepted", jwtReason(hsKeys, new Jwt.Options().algorithms("HS256").maxAge(900).clock(clock::get), t4));
        eq("jwt max age exceeded", "too_old", jwtReason(hsKeys, new Jwt.Options().algorithms("HS256").maxAge(300).clock(clock::get), t4));
        eq("jwt max age needs iat", "iat_missing", jwtReason(hsKeys, new Jwt.Options().algorithms("HS256").maxAge(300).clock(clock::get), Jwt.sign("HS256", claims, hs, null)));

        // short hmac secret
        SecretKeySpec weak = new SecretKeySpec("short".getBytes(StandardCharsets.UTF_8), "HmacSHA256");
        throwsOf("jwt sign refuses short secret", IllegalArgumentException.class, () -> Jwt.sign("HS256", claims, weak, null));
        eq("jwt verify refuses short secret", "key_mismatch", jwtReason(Jwt.Keys.of(weak), hsOpts, good));

        // kid rotation
        SecretKeySpec hs2 = new SecretKeySpec("fedcba9876543210fedcba9876543210".getBytes(StandardCharsets.UTF_8), "HmacSHA256");
        Map<String, java.security.Key> ring = new LinkedHashMap<>();
        ring.put("k1", hs);
        ring.put("k2", hs2);
        Jwt.Keys kr = Jwt.Keys.ofKids(ring);
        eq("jwt kid k1", "accepted", jwtReason(kr, hsOpts, Jwt.sign("HS256", claims, hs, "k1")));
        eq("jwt kid k2", "accepted", jwtReason(kr, hsOpts, Jwt.sign("HS256", claims, hs2, "k2")));
        eq("jwt kid wrong key for kid", "bad_signature", jwtReason(kr, hsOpts, Jwt.sign("HS256", claims, hs2, "k1")));
        eq("jwt kid unknown", "key_not_found", jwtReason(kr, hsOpts, Jwt.sign("HS256", claims, hs, "k9")));
        eq("jwt kid missing with key ring", "key_not_found", jwtReason(kr, hsOpts, Jwt.sign("HS256", claims, hs, null)));

        // RS256 + algorithm confusion
        KeyPairGenerator rg = KeyPairGenerator.getInstance("RSA");
        rg.initialize(2048);
        KeyPair rsa = rg.generateKeyPair();
        Jwt.Options rsOpts = new Jwt.Options().algorithms("RS256").clock(clock::get);
        String rs = Jwt.sign("RS256", claims, rsa.getPrivate(), "r1");
        eq("jwt RS256 roundtrip", "accepted", jwtReason(Jwt.Keys.of(rsa.getPublic()), rsOpts, rs));
        KeyPair rsa2 = rg.generateKeyPair();
        eq("jwt RS256 wrong key", "bad_signature", jwtReason(Jwt.Keys.of(rsa2.getPublic()), rsOpts, rs));
        // attacker signs HS256 with the RSA public key bytes as the secret
        byte[] pubBytes = rsa.getPublic().getEncoded();
        String confused = forge("{\"alg\":\"HS256\"}", "{\"sub\":\"admin\",\"exp\":4102444800}",
                Codec.hmac(pubBytes, Codec.utf8(Codec.b64url(Codec.utf8("{\"alg\":\"HS256\"}")) + "."
                        + Codec.b64url(Codec.utf8("{\"sub\":\"admin\",\"exp\":4102444800}")))));
        eq("jwt alg confusion HS256 with RSA key", "key_mismatch",
                jwtReason(Jwt.Keys.of(rsa.getPublic()), new Jwt.Options().algorithms("HS256", "RS256").clock(clock::get), confused));
        eq("jwt RS256 token against HMAC key", "key_mismatch", jwtReason(hsKeys, new Jwt.Options().algorithms("RS256").clock(clock::get), rs));
        throwsOf("jwt sign RS256 with public key", IllegalArgumentException.class, () -> Jwt.sign("RS256", claims, rsa.getPublic(), null));
        KeyPairGenerator weakRsa = KeyPairGenerator.getInstance("RSA");
        weakRsa.initialize(1024);
        KeyPair small = weakRsa.generateKeyPair();
        eq("jwt rejects 1024-bit RSA", "key_mismatch", jwtReason(Jwt.Keys.of(small.getPublic()), rsOpts, forge("{\"alg\":\"RS256\"}", "{}", new byte[128])));

        // ES256
        KeyPairGenerator eg = KeyPairGenerator.getInstance("EC");
        eg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair ec = eg.generateKeyPair();
        Jwt.Options esOpts = new Jwt.Options().algorithms("ES256").clock(clock::get);
        String es = Jwt.sign("ES256", claims, ec.getPrivate(), null);
        eq("jwt ES256 roundtrip", "accepted", jwtReason(Jwt.Keys.of(ec.getPublic()), esOpts, es));
        eq("jwt ES256 raw signature is 64 bytes", 64, Codec.unb64url(es.split("\\.")[2]).length);
        eq("jwt ES256 wrong key", "bad_signature", jwtReason(Jwt.Keys.of(eg.generateKeyPair().getPublic()), esOpts, es));
        String[] ep = es.split("\\.");
        byte[] esSig = Codec.unb64url(ep[2]);
        esSig[10] ^= 1;
        eq("jwt ES256 tampered", "bad_signature", jwtReason(Jwt.Keys.of(ec.getPublic()), esOpts, ep[0] + "." + ep[1] + "." + Codec.b64url(esSig)));
        eq("jwt ES256 short signature", "bad_signature", jwtReason(Jwt.Keys.of(ec.getPublic()), esOpts, ep[0] + "." + ep[1] + "." + Codec.b64url(new byte[10])));
        // RFC 7515 appendix A.3 (ES256) public key and token
        AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
        ap.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec spec = ap.getParameterSpec(ECParameterSpec.class);
        ECPoint pt = new ECPoint(new BigInteger(1, Codec.unb64url("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU")),
                new BigInteger(1, Codec.unb64url("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0")));
        PublicKey rfcKey = KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(pt, spec));
        String rfcToken = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ."
                + "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
        eq("jwt RFC 7515 A.3 ES256 vector", "joe", Jwt.verify(rfcToken, Jwt.Keys.of(rfcKey),
                new Jwt.Options().algorithms("ES256").clock(() -> 1300819000L)).get("iss"));

        // EdDSA
        KeyPair ed = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        Jwt.Options edOpts = new Jwt.Options().algorithms("EdDSA").clock(clock::get);
        String edTok = Jwt.sign("EdDSA", claims, ed.getPrivate(), null);
        eq("jwt EdDSA roundtrip", "accepted", jwtReason(Jwt.Keys.of(ed.getPublic()), edOpts, edTok));
        eq("jwt EdDSA wrong key", "bad_signature", jwtReason(Jwt.Keys.of(KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPublic()), edOpts, edTok));
        // RFC 8037 A.4: signature must verify (payload is not JSON, so a good signature ends at "malformed")
        byte[] spki = new byte[12 + 32];
        System.arraycopy(new byte[] {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}, 0, spki, 0, 12);
        System.arraycopy(Codec.unb64url("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"), 0, spki, 12, 32);
        PublicKey rfc8037 = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
        String rfc8037Token = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc."
                + "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";
        eq("jwt RFC 8037 A.4 EdDSA signature verifies", "malformed", jwtReason(Jwt.Keys.of(rfc8037), edOpts, rfc8037Token));
        eq("jwt RFC 8037 with one bit flipped", "bad_signature", jwtReason(Jwt.Keys.of(rfc8037), edOpts, rfc8037Token.replace("RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc", "RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmd")));
        eq("jwt EdDSA token with ES256 key", "key_mismatch", jwtReason(Jwt.Keys.of(ec.getPublic()), edOpts, edTok));
    }

    // ---------------------------------------------------------------- session, cookies, refresh

    static void sessionTests() {
        String t = Session.sign("user:42", SECRET, 600, 1000);
        check("session format", t.startsWith("lofs1.") && t.split("\\.").length == 3);
        eq("session verifies", "user:42", Session.verify(t, SECRET, 1500).orElse("-"));
        eq("session expires", true, Session.verify(t, SECRET, 1600).isEmpty());
        eq("session wrong secret", true, Session.verify(t, "fedcba9876543210fedcba9876543210".getBytes(StandardCharsets.UTF_8), 1500).isEmpty());
        String[] p = t.split("\\.");
        String forged = p[0] + "." + Codec.b64url("{\"exp\":1600,\"iat\":1000,\"v\":\"user:1\"}".getBytes(StandardCharsets.UTF_8)) + "." + p[2];
        eq("session tamper value", true, Session.verify(forged, SECRET, 1500).isEmpty());
        String extended = p[0] + "." + Codec.b64url("{\"exp\":999999999,\"iat\":1000,\"v\":\"user:42\"}".getBytes(StandardCharsets.UTF_8)) + "." + p[2];
        eq("session tamper expiry", true, Session.verify(extended, SECRET, 1500).isEmpty());
        eq("session garbage", true, Session.verify("nope", SECRET, 1).isEmpty());
        eq("session oversize", true, Session.verify("a".repeat(5000), SECRET, 1).isEmpty());
        byte[] old = "fedcba9876543210fedcba9876543210".getBytes(StandardCharsets.UTF_8);
        String oldTok = Session.sign("x", old, 600, 1000);
        eq("session rotation accepts old secret", "x", Session.verify(oldTok, List.of(SECRET, old), 1100).orElse("-"));
        throwsOf("session short secret refused", IllegalArgumentException.class, () -> Session.sign("x", new byte[8], 60, 1));
        eq("session unicode value", "café", Session.verify(Session.sign("café", SECRET, 60, 1), SECRET, 2).orElse("-"));
    }

    static void cookieTests() {
        eq("cookie defaults", "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax", Cookies.builder("sid", "abc").build());
        eq("cookie host prefix", "__Host-sid=abc; Path=/; Max-Age=60; Secure; HttpOnly; SameSite=Strict",
                Cookies.builder("sid", "abc").hostPrefix(true).sameSite("Strict").maxAge(60).build());
        eq("cookie SameSite=None forces Secure", true, Cookies.builder("a", "b").secure(false).sameSite("None").build().contains("; Secure"));
        throwsOf("cookie header injection in value", IllegalArgumentException.class, () -> Cookies.builder("a", "b\r\nSet-Cookie: x=y").build());
        throwsOf("cookie semicolon in value", IllegalArgumentException.class, () -> Cookies.builder("a", "b; Domain=evil").build());
        throwsOf("cookie host prefix with domain", IllegalArgumentException.class, () -> Cookies.builder("a", "b").hostPrefix(true).domain("x.ng").build());
        throwsOf("cookie host prefix with path", IllegalArgumentException.class, () -> Cookies.builder("a", "b").hostPrefix(true).path("/app").build());
        throwsOf("cookie bad SameSite", IllegalArgumentException.class, () -> Cookies.builder("a", "b").sameSite("Sometimes"));
    }

    static void refreshTests() {
        AtomicLong now = new AtomicLong(1000);
        RefreshTokens.MemoryStore store = new RefreshTokens.MemoryStore();
        RefreshTokens rt = new RefreshTokens(store, 3600, now::get);
        RefreshTokens.Issued a = rt.issue("fam-1");
        check("refresh token prefix", a.token.startsWith("lrt1_"));
        RefreshTokens.Issued b = rt.rotate(a.token);
        eq("refresh keeps family", "fam-1", b.family);
        check("refresh new token differs", !a.token.equals(b.token));
        RefreshTokens.Issued c = rt.rotate(b.token);
        try {
            rt.rotate(a.token);
            TestRunner.failures.add("refresh reuse should throw");
        } catch (RefreshTokens.RefreshException e) {
            eq("refresh reuse flagged", true, e.reuse());
        }
        eq("refresh family revoked", true, store.revokedFamilies().contains("fam-1"));
        try {
            rt.rotate(c.token);
            TestRunner.failures.add("refresh after revoke should throw");
        } catch (RefreshTokens.RefreshException e) {
            eq("refresh latest token dead after reuse", false, e.reuse());
        }
        RefreshTokens.Issued other = rt.issue("fam-2");
        eq("refresh other family unaffected", "fam-2", rt.rotate(other.token).family);
        throwsOf("refresh unknown token", RefreshTokens.RefreshException.class, () -> rt.rotate("lrt1_" + "x".repeat(43)));
        throwsOf("refresh wrong shape", RefreshTokens.RefreshException.class, () -> rt.rotate("garbage"));
        RefreshTokens.Issued shortLived = rt.issue("fam-3");
        now.set(1000 + 3601);
        throwsOf("refresh expired", RefreshTokens.RefreshException.class, () -> rt.rotate(shortLived.token));
        eq("refresh stores hashes only", true, store.find(shortLived.token) == null);
        // concurrent rotation of one token: exactly one winner
        now.set(2000);
        RefreshTokens.Issued race = rt.issue("fam-4");
        AtomicInteger wins = new AtomicInteger();
        Thread[] ts = new Thread[8];
        for (int i = 0; i < ts.length; i++) {
            ts[i] = new Thread(() -> {
                try {
                    rt.rotate(race.token);
                    wins.incrementAndGet();
                } catch (RefreshTokens.RefreshException ignored) {
                    // lost the race
                }
            });
            ts[i].start();
        }
        for (Thread t : ts) {
            try {
                t.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        eq("refresh concurrent rotation has one winner", 1, wins.get());
    }

    // ---------------------------------------------------------------- csrf, nonce, signing

    static void csrfNonceSigningTests() {
        String t = Csrf.issue("sess-1", SECRET);
        eq("csrf verifies", true, Csrf.verify(t, "sess-1", SECRET));
        eq("csrf bound to session", false, Csrf.verify(t, "sess-2", SECRET));
        eq("csrf tampered", false, Csrf.verify(t.substring(0, t.length() - 2) + "AA", "sess-1", SECRET));
        eq("csrf garbage", false, Csrf.verify("a.b.c", "sess-1", SECRET));
        eq("csrf double submit ok", true, Csrf.verifyDoubleSubmit(t, t, "sess-1", SECRET));
        eq("csrf double submit mismatch", false, Csrf.verifyDoubleSubmit(t, Csrf.issue("sess-1", SECRET), "sess-1", SECRET));
        eq("csrf double submit missing header", false, Csrf.verifyDoubleSubmit(t, null, "sess-1", SECRET));
        eq("csrf unsafe methods", true, Csrf.isUnsafeMethod("post") && Csrf.isUnsafeMethod("DELETE") && !Csrf.isUnsafeMethod("get"));

        AtomicLong ms = new AtomicLong(0);
        Nonce.MemoryStore ns = new Nonce.MemoryStore(1000, ms::get);
        eq("nonce first use", true, Nonce.check(ns, "n-1", 10));
        eq("nonce replay", false, Nonce.check(ns, "n-1", 10));
        ms.set(10_001);
        eq("nonce after ttl", true, Nonce.check(ns, "n-1", 10));
        eq("nonce rejects empty", false, Nonce.check(ns, "", 10));
        eq("nonce rejects spaces", false, Nonce.check(ns, "a b", 10));
        Nonce.MemoryStore tiny = new Nonce.MemoryStore(3, ms::get);
        for (int i = 0; i < 10; i++) Nonce.check(tiny, "n" + i, 1000);
        eq("nonce store stays bounded (oldest evicted)", true, Nonce.check(tiny, "n0", 1000));
        eq("nonce store keeps recent", false, Nonce.check(tiny, "n9", 1000));

        byte[] body = "{\"a\":1}".getBytes(StandardCharsets.UTF_8);
        String sig = RequestSigning.sign(SECRET, "post", "/v1/pay?x=1", body, 1700000000L);
        check("request signature header format", sig.startsWith("t=1700000000,v1=") && sig.length() == 16 + 64);
        eq("request verify ok", true, RequestSigning.verify(SECRET, "POST", "/v1/pay?x=1", body, sig, 1700000100L, 300));
        eq("request verify stale", false, RequestSigning.verify(SECRET, "POST", "/v1/pay?x=1", body, sig, 1700000400L, 300));
        eq("request verify wrong body", false, RequestSigning.verify(SECRET, "POST", "/v1/pay?x=1", "{\"a\":2}".getBytes(StandardCharsets.UTF_8), sig, 1700000100L, 300));
        eq("request verify wrong path", false, RequestSigning.verify(SECRET, "POST", "/v1/pay?x=2", body, sig, 1700000100L, 300));
        eq("request verify wrong method", false, RequestSigning.verify(SECRET, "PUT", "/v1/pay?x=1", body, sig, 1700000100L, 300));
        eq("request verify bad ts", false, RequestSigning.verify(SECRET, "POST", "/v1/pay?x=1", body, "t=abc,v1=00", 1700000100L, 300));
        eq("request headers", "t=1700000000", RequestSigning.headers(SECRET, "POST", "/p", null, 1700000000L).get("LOF-Signature").substring(0, 12));
    }

    static void headerTests() {
        SecureHeaders.Result r = SecureHeaders.secure();
        String csp = r.headers.get("Content-Security-Policy");
        check("csp has nonce", csp.contains("'nonce-" + r.nonce + "'"));
        check("csp blocks objects and framing", csp.contains("object-src 'none'") && csp.contains("frame-ancestors 'none'"));
        check("hsts present", r.headers.get("Strict-Transport-Security").startsWith("max-age=63072000"));
        eq("nosniff", "nosniff", r.headers.get("X-Content-Type-Options"));
        check("nonce differs per response", !r.nonce.equals(SecureHeaders.secure().nonce));
        SecureHeaders.Result api = SecureHeaders.secure(new SecureHeaders.Options().api(true).hsts(false));
        eq("api csp", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'", api.headers.get("Content-Security-Policy"));
        eq("api no-store", "no-store", api.headers.get("Cache-Control"));
        eq("hsts off", false, api.headers.containsKey("Strict-Transport-Security"));
        throwsOf("csp injection refused", IllegalArgumentException.class, () -> new SecureHeaders.Options().connectSrc("https://a.ng; script-src *"));
    }

    // ---------------------------------------------------------------- waf

    static Waf.Verdict waf(Waf.Mode m, String path, Map<String, List<String>> q, Object body) { return new Waf(m).inspect(path, q, body); }

    static void wafTests() {
        Map<String, List<String>> none = new LinkedHashMap<>();
        check("waf union select", waf(Waf.Mode.BLOCK, "/a", Map.of("q", List.of("1 UNION  SELECT password FROM users")), null).blocked);
        check("waf stacked drop", waf(Waf.Mode.BLOCK, "/a", Map.of("q", List.of("1; DROP TABLE accounts")), null).blocked);
        check("waf tautology", waf(Waf.Mode.BLOCK, "/a", Map.of("q", List.of("' OR '1'='1")), null).blocked);
        check("waf time based", waf(Waf.Mode.BLOCK, "/a", Map.of("q", List.of("1 and sleep(5)")), null).blocked);
        check("waf xss script", waf(Waf.Mode.BLOCK, "/a", Map.of("q", List.of("<script>alert(1)</script>")), null).blocked);
        check("waf xss handler", waf(Waf.Mode.BLOCK, "/a", Map.of("q", List.of("<img src=x onerror=alert(1)>")), null).blocked);
        check("waf path traversal in path", waf(Waf.Mode.BLOCK, "/files/../../etc/passwd", none, null).blocked);
        check("waf double encoded traversal", waf(Waf.Mode.BLOCK, "/files/%252e%252e%252f%252e%252e%252fetc/passwd", none, null).blocked);
        check("waf cmd injection chain", waf(Waf.Mode.BLOCK, "/a", Map.of("host", List.of("8.8.8.8; cat /etc/passwd")), null).blocked);
        check("waf cmd substitution", waf(Waf.Mode.BLOCK, "/a", Map.of("n", List.of("$(whoami)")), null).blocked);
        Map<String, Object> nested = new LinkedHashMap<>();
        nested.put("narration", List.of(Map.of("deep", "1 UNION SELECT 1")));
        check("waf finds nested json string", waf(Waf.Mode.BLOCK, "/a", none, nested).blocked);
        check("waf json key too", waf(Waf.Mode.BLOCK, "/a", none, Map.of("<script>alert(1)</script>", "x")).blocked);
        Waf.Verdict report = waf(Waf.Mode.REPORT, "/a", Map.of("q", List.of("<script>alert(1)</script>")), null);
        check("waf report mode scores but never blocks", report.score >= 5 && !report.blocked && !report.matches.isEmpty());
        eq("waf off scores nothing", 0, waf(Waf.Mode.OFF, "/a", Map.of("q", List.of("<script>")), null).score);
        for (String ok : new String[] {"Payment for rent and electricity", "O'Brien & Sons Ltd", "café ₦ 12,500.00", "select a plan", "union of workers",
            "Transfer to Chidi (savings) - ref 2026/12/20", "user@example.ng", "I will drop by at 5; call me"}) {
            check("waf benign: " + ok, !waf(Waf.Mode.BLOCK, "/api/transfers", Map.of("narration", List.of(ok)), Map.of("note", ok)).blocked);
        }
        check("waf single weak signal below threshold", !new Waf(Waf.Mode.BLOCK, 5).inspect("/a", Map.of("q", List.of("x'--")), null).blocked);
        check("waf lower threshold blocks it", new Waf(Waf.Mode.BLOCK, 3).inspect("/a", Map.of("q", List.of("x'--")), null).blocked);
    }

    // ---------------------------------------------------------------- urls

    static Urls.Resolver fixed(String... ips) {
        return host -> {
            InetAddress[] out = new InetAddress[ips.length];
            for (int i = 0; i < ips.length; i++) out[i] = Ip.parse(ips[i]);
            return out;
        };
    }

    static String unsafe(String url, Urls.Resolver r) {
        try {
            Urls.safeOutbound(url, java.util.Set.of("https"), r);
            return "ok";
        } catch (Urls.UnsafeUrlException e) {
            return "refused";
        }
    }

    static void urlTests() throws Exception {
        eq("ssrf public ok", "ok", unsafe("https://api.example.ng/hook", fixed("93.184.216.34")));
        Urls.SafeTarget t = Urls.safeOutbound("https://api.example.ng:8443/hook", java.util.Set.of("https"), fixed("93.184.216.34"));
        eq("ssrf target port", 8443, t.port);
        eq("ssrf target pinned address", "93.184.216.34", t.address.getHostAddress());
        for (String bad : new String[] {"10.1.2.3", "127.0.0.1", "169.254.169.254", "192.168.1.1", "172.16.5.5", "100.64.0.1", "0.0.0.0",
            "::1", "fe80::1", "fc00::1", "fd12:3456::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::1", "224.0.0.1", "198.18.0.1"}) {
            eq("ssrf resolves to " + bad, "refused", unsafe("https://evil.example.ng/", fixed(bad)));
        }
        eq("ssrf any private among answers (rebinding)", "refused", unsafe("https://evil.example.ng/", fixed("93.184.216.34", "10.0.0.5")));
        eq("ssrf literal metadata ip", "refused", unsafe("https://169.254.169.254/latest/meta-data", fixed()));
        eq("ssrf literal loopback v6", "refused", unsafe("https://[::1]/", fixed()));
        eq("ssrf decimal ip", "refused", unsafe("https://2130706433/", fixed("93.184.216.34")));
        eq("ssrf hex ip", "refused", unsafe("https://0x7f.0.0.1/", fixed("93.184.216.34")));
        eq("ssrf localhost name", "refused", unsafe("https://localhost/", fixed("93.184.216.34")));
        eq("ssrf internal suffix", "refused", unsafe("https://db.internal/", fixed("93.184.216.34")));
        eq("ssrf credentials in url", "refused", unsafe("https://user:pw@example.ng/", fixed("93.184.216.34")));
        eq("ssrf http refused by default", "refused", unsafe("http://example.ng/", fixed("93.184.216.34")));
        eq("ssrf file scheme", "refused", unsafe("file:///etc/passwd", fixed("93.184.216.34")));
        eq("ssrf gopher scheme", "refused", unsafe("gopher://example.ng/", fixed("93.184.216.34")));
        eq("ssrf backslash trick", "refused", unsafe("https://example.ng\\@evil.com/", fixed("93.184.216.34")));
        eq("ssrf unresolvable", "refused", unsafe("https://nope.example.ng/", host -> { throw new UnknownHostException(host); }));
        eq("ssrf null", "refused", unsafe(null, fixed("93.184.216.34")));
        Urls.SafeTarget http = Urls.safeOutbound("http://example.ng/", java.util.Set.of("http", "https"), fixed("93.184.216.34"));
        eq("ssrf http allowed when configured, default port", 80, http.port);

        List<String> allowed = List.of("app.example.ng", "*.example.ng");
        eq("redirect relative", "/dashboard", Urls.safeRedirect("/dashboard", allowed, "/"));
        eq("redirect protocol-relative", "/", Urls.safeRedirect("//evil.com", allowed, "/"));
        eq("redirect backslash", "/", Urls.safeRedirect("/\\evil.com", allowed, "/"));
        eq("redirect allowed host", "https://app.example.ng/x", Urls.safeRedirect("https://app.example.ng/x", allowed, "/"));
        eq("redirect wildcard sub", "https://pay.example.ng/", Urls.safeRedirect("https://pay.example.ng/", allowed, "/"));
        eq("redirect wildcard needs a subdomain", "/", Urls.safeRedirect("https://example.ng/", List.of("*.example.ng"), "/"));
        eq("redirect lookalike", "/", Urls.safeRedirect("https://example.ng.evil.com/", allowed, "/"));
        eq("redirect userinfo trick", "/", Urls.safeRedirect("https://app.example.ng@evil.com/", allowed, "/"));
        eq("redirect http refused", "/", Urls.safeRedirect("http://app.example.ng/", allowed, "/"));
        eq("redirect javascript", "/", Urls.safeRedirect("javascript:alert(1)", allowed, "/"));
        eq("redirect crlf", "/", Urls.safeRedirect("/a\r\nSet-Cookie: x=y", allowed, "/"));
        eq("redirect empty", "/", Urls.safeRedirect("", allowed, "/"));
        eq("ip cidr v4", true, Ip.inCidr(Ip.parse("10.1.2.3"), "10.0.0.0/8"));
        eq("ip cidr v4 miss", false, Ip.inCidr(Ip.parse("11.1.2.3"), "10.0.0.0/8"));
        eq("ip cidr v6", true, Ip.inCidr(Ip.parse("2001:db8::1"), "2001:db8::/32"));
        eq("ip cidr mixed family", false, Ip.inCidr(Ip.parse("10.0.0.1"), "2001:db8::/32"));
        eq("ip parse refuses names", true, Ip.parse("example.com") == null);
        eq("ip parse refuses short forms", true, Ip.parse("127.1") == null);
    }

    // ---------------------------------------------------------------- policy bundle

    static PolicyBundle pb(String json) { return PolicyBundle.ofVerified(obj(json)); }

    static GuardRequest.Builder rq(String method, String path) { return GuardRequest.builder(method, path).ip("203.0.113.9").header("user-agent", "Mozilla/5.0 Chrome/120"); }

    static String act(PolicyBundle b, GuardRequest r) {
        PolicyBundle.Outcome o = b.evaluate(r, new RateLimiter(), 0);
        return o.action == null ? "allow" : o.action.wire() + ":" + o.reason;
    }

    static void bundleTests() {
        Map<String, Object> bundle = obj("{\"version\":3,\"issued_at\":\"2026-12-20T10:00:00Z\",\"routes\":[{\"pattern\":\"/api/transfers/*\","
                + "\"methods\":[\"POST\"],\"rules\":{\"rate\":{\"per_ip\":5,\"window_s\":60},\"waf\":\"block\"}}],\"intel\":{\"tor_cidrs\":[\"10.0.0.0/8\"]}}");
        eq("bundle canonical equals python", "{\"intel\":{\"tor_cidrs\":[\"10.0.0.0/8\"]},\"issued_at\":\"2026-12-20T10:00:00Z\",\"routes\":[{\"methods\":[\"POST\"],"
                + "\"pattern\":\"/api/transfers/*\",\"rules\":{\"rate\":{\"per_ip\":5,\"window_s\":60},\"waf\":\"block\"}}],\"version\":3}", Canonical.json(bundle));
        String sig = PolicyBundle.sign(bundle, BUNDLE_KEY);
        eq("bundle signature matches python", "82215fedcde1c597a0f3fd0ddf0fb001d14e14eb3834f029fe6acccfa523b46e", sig);
        bundle.put("signature", sig);
        eq("bundle verifies", true, PolicyBundle.verifySignature(bundle, BUNDLE_KEY));
        eq("bundle parse ok", 3L, PolicyBundle.parse(Json.write(bundle), BUNDLE_KEY).version());
        eq("bundle wrong key", false, PolicyBundle.verifySignature(bundle, "lofbk_" + "B".repeat(43)));
        Map<String, Object> evil = new LinkedHashMap<>(bundle);
        evil.put("routes", List.of());
        eq("bundle tamper detected", false, PolicyBundle.verifySignature(evil, BUNDLE_KEY));
        throwsOf("bundle parse refuses bad signature", PolicyBundle.BundleException.class, () -> PolicyBundle.parse(Json.write(evil), BUNDLE_KEY));
        throwsOf("bundle parse refuses non json", PolicyBundle.BundleException.class, () -> PolicyBundle.parse("<html>", BUNDLE_KEY));
        Map<String, Object> noSig = new LinkedHashMap<>(bundle);
        noSig.remove("signature");
        eq("bundle without signature refused", false, PolicyBundle.verifySignature(noSig, BUNDLE_KEY));
        Map<String, Object> withFloat = new LinkedHashMap<>(bundle);
        withFloat.put("x", 1.5);
        eq("bundle with float never trusted", false, PolicyBundle.verifySignature(withFloat, BUNDLE_KEY));
        throwsOf("bundle key format enforced", IllegalArgumentException.class, () -> PolicyBundle.sign(bundle, "wrong"));

        // globs
        eq("glob * one segment", true, PolicyBundle.globMatch("/api/*/x", "/api/a/x"));
        eq("glob * not two segments", false, PolicyBundle.globMatch("/api/*/x", "/api/a/b/x"));
        eq("glob * not empty", false, PolicyBundle.globMatch("/api/*", "/api"));
        eq("glob ** remainder", true, PolicyBundle.globMatch("/api/**", "/api/a/b/c"));
        eq("glob ** zero segments", true, PolicyBundle.globMatch("/api/**", "/api"));
        eq("glob exact", false, PolicyBundle.globMatch("/api/pay", "/api/pay/1"));
        eq("glob ** alone", true, PolicyBundle.globMatch("/**", "/anything/here"));
        eq("glob in-segment wildcard (v2 vector superset)", true, PolicyBundle.globMatch("/files/*.json", "/files/a.json"));
        eq("path normalise dots and encoding", "/admin", PolicyBundle.normalizePath("/api/%2e%2e/admin", false));
        eq("path normalise double slash and backslash", "/api/pay", PolicyBundle.normalizePath("//api\\\\pay/", false));
        eq("path normalise strips query", "/api/pay", PolicyBundle.normalizePath("/api/pay?x=1", false));

        PolicyBundle routes = pb("{\"routes\":[{\"pattern\":\"/api/admin/**\",\"rules\":{\"ip_allow\":[\"198.51.100.0/24\"]}},"
                + "{\"pattern\":\"/api/**\",\"rules\":{\"waf\":\"off\"}},{\"pattern\":\"/api/transfers/*\",\"methods\":[\"POST\"],\"rules\":{\"ip_deny\":[\"203.0.113.9\"]}}]}");
        eq("first match wins (broad route shadows later)", "/api/**", routes.match("POST", "/api/transfers/1").pattern);
        eq("route admin matched first", "/api/admin/**", routes.match("GET", "/api/admin/users").pattern);
        eq("no match", true, routes.match("GET", "/public") == null);
        eq("traversal cannot dodge the admin route", "/api/admin/**", routes.match("GET", "/api/x/../admin/users").pattern);
        eq("method filter", true, pb("{\"routes\":[{\"pattern\":\"/p\",\"methods\":[\"POST\"],\"rules\":{}}]}").match("GET", "/p") == null);

        // rules, in order
        eq("rule no route allows", "allow", act(routes, rq("GET", "/public").build()));
        eq("rule ip_allow blocks outsiders", "block:ip_not_allowed", act(routes, rq("GET", "/api/admin/x").build()));
        eq("rule ip_allow lets insiders", "allow", act(routes, rq("GET", "/api/admin/x").ip("198.51.100.7").build()));
        PolicyBundle deny = pb("{\"routes\":[{\"pattern\":\"/p\",\"rules\":{\"ip_deny\":[\"203.0.113.0/24\"],\"country_deny\":[\"KP\"]}}]}");
        eq("rule ip_deny cidr", "block:ip_deny", act(deny, rq("GET", "/p").build()));
        eq("rule country_deny", "block:country_deny", act(deny, rq("GET", "/p").ip("8.8.8.8").country("kp").build()));
        PolicyBundle geo = pb("{\"routes\":[{\"pattern\":\"/p\",\"rules\":{\"country_allow\":[\"NG\",\"GH\"],\"asn_deny\":[64500,\"AS64501\"]}}]}");
        eq("rule country_allow ok", "allow", act(geo, rq("GET", "/p").country("NG").build()));
        eq("rule country_allow other", "block:country_not_allowed", act(geo, rq("GET", "/p").country("US").build()));
        eq("rule country_allow unknown country refused", "block:country_not_allowed", act(geo, rq("GET", "/p").build()));
        eq("rule asn number", "block:asn_deny", act(geo, rq("GET", "/p").country("NG").asn(64500L).build()));
        eq("rule asn AS string", "block:asn_deny", act(geo, rq("GET", "/p").country("NG").asn(64501L).build()));
        PolicyBundle tor = pb("{\"routes\":[{\"pattern\":\"/p\",\"rules\":{\"block_tor\":true,\"block_datacenter\":true}}],"
                + "\"intel\":{\"tor_cidrs\":[\"185.220.101.0/24\"],\"datacenter_cidrs_compact\":[\"34.0.0.0/8\"]}}");
        eq("rule tor", "block:tor", act(tor, rq("GET", "/p").ip("185.220.101.5").build()));
        eq("rule datacenter", "block:datacenter", act(tor, rq("GET", "/p").ip("34.1.2.3").build()));
        eq("rule residential passes tor/dc", "allow", act(tor, rq("GET", "/p").ip("102.89.33.7").build()));
        PolicyBundle agents = pb("{\"routes\":[{\"pattern\":\"/ai\",\"rules\":{\"ai_agents\":\"block\"}},{\"pattern\":\"/ch\",\"rules\":{\"ai_agents\":\"challenge\",\"bots\":\"block\"}},"
                + "{\"pattern\":\"/bv\",\"rules\":{\"bots\":\"allow_verified\"}}]}");
        eq("rule ai agent block", "block:ai_agent_block", act(agents, rq("GET", "/ai").header("user-agent", "Mozilla/5.0 (compatible; GPTBot/1.1)").build()));
        eq("rule ai agent via Signature-Agent", "block:ai_agent_block", act(agents, rq("GET", "/ai").header("signature-agent", "\"https://agent.example\"").build()));
        eq("rule ai agent challenge", "challenge:ai_agent_challenge", act(agents, rq("GET", "/ch").header("user-agent", "ClaudeBot/1.0").build()));
        eq("rule ai agent challenge is not lifted by challenge_passed (server parity)", "challenge:ai_agent_challenge", act(agents, rq("GET", "/ch").header("user-agent", "ClaudeBot/1.0").challengePassed(true).build()));
        eq("rule human passes ai block", "allow", act(agents, rq("GET", "/ai").build()));
        eq("rule bot block", "block:bot_block", act(agents, rq("GET", "/ch").header("user-agent", "python-requests/2.31").build()));
        eq("rule empty UA is a bot", "block:bot_block", act(agents, rq("GET", "/ch").header("user-agent", "").build()));
        eq("rule verified bot is still blocked by bots=block (server parity)", "block:bot_block", act(agents, rq("GET", "/ch").header("user-agent", "Googlebot/2.1").verifiedBot(true).build()));
        eq("rule allow_verified challenges unverified bot", "challenge:bot_challenge", act(agents, rq("GET", "/bv").header("user-agent", "curl/8.0").build()));
        eq("rule allow_verified passes verified bot", "allow", act(agents, rq("GET", "/bv").header("user-agent", "curl/8.0").verifiedBot(true).build()));

        PolicyBundle rate = pb("{\"routes\":[{\"pattern\":\"/pay\",\"rules\":{\"rate\":{\"per_ip\":2,\"per_account\":1,\"window_s\":60}}}]}");
        RateLimiter rl = new RateLimiter();
        GuardRequest rr = rq("POST", "/pay").ip("1.1.1.1").build();
        eq("rate first", null, rate.evaluate(rr, rl, 10_000).action);
        eq("rate second", null, rate.evaluate(rr, rl, 11_000).action);
        PolicyBundle.Outcome third = rate.evaluate(rr, rl, 12_000);
        eq("rate third limited", Decision.Action.RATE_LIMITED, third.action);
        eq("rate retry-after", 48L, third.retryAfterSeconds);
        eq("rate other ip unaffected", null, rate.evaluate(rq("POST", "/pay").ip("2.2.2.2").build(), rl, 12_000).action);
        eq("rate window resets", null, rate.evaluate(rr, rl, 61_000 + 60_000).action);
        RateLimiter rl2 = new RateLimiter();
        rate.evaluate(rq("POST", "/pay").ip("3.3.3.3").accountId("acct-1").build(), rl2, 1000);
        eq("rate per account across ips", Decision.Action.RATE_LIMITED, rate.evaluate(rq("POST", "/pay").ip("4.4.4.4").accountId("acct-1").build(), rl2, 2000).action);

        PolicyBundle hours = pb("{\"routes\":[{\"pattern\":\"/h\",\"rules\":{\"hours\":{\"tz\":\"Africa/Lagos\",\"allow\":[[\"08:00\",\"20:00\"]]}}}]}");
        long lagos10 = Instant.parse("2026-12-20T09:00:00Z").toEpochMilli(); // 10:00 Lagos (UTC+1)
        long lagos23 = Instant.parse("2026-12-20T22:00:00Z").toEpochMilli(); // 23:00 Lagos
        eq("hours inside", null, hours.evaluate(rq("GET", "/h").build(), new RateLimiter(), lagos10).action);
        eq("hours outside", Decision.Action.BLOCK, hours.evaluate(rq("GET", "/h").build(), new RateLimiter(), lagos23).action);
        PolicyBundle night = pb("{\"routes\":[{\"pattern\":\"/h\",\"rules\":{\"hours\":{\"tz\":\"UTC\",\"allow\":[[\"22:00\",\"02:00\"]]}}}]}");
        eq("hours wraps midnight", null, night.evaluate(rq("GET", "/h").build(), new RateLimiter(), Instant.parse("2026-12-20T23:30:00Z").toEpochMilli()).action);
        eq("hours wrap outside", Decision.Action.BLOCK, night.evaluate(rq("GET", "/h").build(), new RateLimiter(), Instant.parse("2026-12-20T12:00:00Z").toEpochMilli()).action);
        eq("hours unknown zone falls back to UTC (server parity)", null, pb("{\"routes\":[{\"pattern\":\"/h\",\"rules\":{\"hours\":{\"tz\":\"Mars/Base\",\"allow\":[[\"00:00\",\"23:59\"]]}}}]}")
                .evaluate(rq("GET", "/h").build(), new RateLimiter(), 0).action);

        PolicyBundle misc = pb("{\"routes\":[{\"pattern\":\"/up\",\"rules\":{\"max_body_kb\":1}},{\"pattern\":\"/w\",\"rules\":{\"waf\":\"block\"}},{\"pattern\":\"/wr\",\"rules\":{\"waf\":\"report\"}},"
                + "{\"pattern\":\"/c\",\"rules\":{\"require_challenge\":true}},{\"pattern\":\"/a\",\"rules\":{\"assess_event\":\"transfer\"}}]}");
        eq("body size over", "block:body_too_large", act(misc, rq("POST", "/up").contentLength(2048).build()));
        eq("body size ok", "allow", act(misc, rq("POST", "/up").contentLength(1024).build()));
        eq("body size from buffered body", "block:body_too_large", act(misc, rq("POST", "/up").body(new byte[2000]).build()));
        eq("waf block via route", "block:waf_block", act(misc, rq("GET", "/w").query(Map.of("q", List.of("1 union select 2"))).build()));
        eq("waf block via json body", "block:waf_block", act(misc, rq("POST", "/w").body("{\"n\":\"<script>alert(1)</script>\"}".getBytes(StandardCharsets.UTF_8)).build()));
        eq("waf report mode allows", "allow", act(misc, rq("GET", "/wr").query(Map.of("q", List.of("1 union select 2"))).build()));
        PolicyBundle.Outcome wr = misc.evaluate(rq("GET", "/wr").query(Map.of("q", List.of("1 union select 2"))).build(), new RateLimiter(), 0);
        check("waf report mode surfaces signals", wr.signals.contains("waf:sqli.union"));
        eq("require_challenge", "challenge:challenge_required", act(misc, rq("POST", "/c").build()));
        eq("require_challenge passed", "allow", act(misc, rq("POST", "/c").challengePassed(true).build()));
        eq("assess_event reported", "transfer", misc.evaluate(rq("POST", "/a").build(), new RateLimiter(), 0).assessEvent);

        PolicyBundle ind = pb("{\"routes\":[],\"intel\":{\"indicators\":[{\"type\":\"cidr\",\"value\":\"198.51.100.0/24\"},{\"type\":\"ip\",\"value\":\"192.0.2.1\",\"expires_at\":0},{\"type\":\"ip\",\"value\":\"192.0.2.2\",\"expires_at\":99999999999}]}}");
        eq("indicator denies everywhere", "block:indicator", act(ind, rq("GET", "/anything").ip("198.51.100.4").build()));
        eq("indicator expired is ignored", "allow", act(ind, rq("GET", "/anything").ip("192.0.2.1").build()));
        eq("indicator not expired", "block:indicator", act(ind, rq("GET", "/anything").ip("192.0.2.2").build()));
    }

    // ---------------------------------------------------------------- guard

    static LofGuard.Config cfg(PolicyBundle b) { return new LofGuard.Config().bundle(() -> b).wafMode(Waf.Mode.OFF); }

    static void guardTests() {
        PolicyBundle b = pb("{\"routes\":[{\"pattern\":\"/blocked\",\"rules\":{\"ip_deny\":[\"203.0.113.9\"]}},{\"pattern\":\"/chal\",\"rules\":{\"require_challenge\":true}},"
                + "{\"pattern\":\"/rate\",\"rules\":{\"rate\":{\"per_ip\":1,\"window_s\":60}}},{\"pattern\":\"/money\",\"rules\":{\"assess_event\":\"transfer\"}}]}");
        LofGuard g = new LofGuard(cfg(b));
        Decision ok = g.check(rq("GET", "/free").build());
        eq("guard allow", Decision.Action.ALLOW, ok.action());
        check("guard request id header", ok.headers().get("LOF-Request-Id").startsWith("lofreq_") && ok.requestId().equals(ok.headers().get("LOF-Request-Id")));
        check("guard adds security headers on allow", ok.headers().containsKey("Strict-Transport-Security") && ok.headers().containsKey("Content-Security-Policy"));
        Decision blocked = g.check(rq("GET", "/blocked").build());
        eq("guard block action", Decision.Action.BLOCK, blocked.action());
        eq("guard block status", 403, blocked.status());
        check("guard body has request id and no input echo", blocked.body().contains(blocked.requestId()) && !blocked.body().contains("203.0.113.9"));
        Decision ch = g.check(rq("POST", "/chal").build());
        eq("guard challenge status", 401, ch.status());
        eq("guard challenge header", "required", ch.headers().get("LOF-Challenge"));
        LofGuard.Config rc = cfg(b).clock(() -> 5_000L);
        LofGuard rg = new LofGuard(rc);
        eq("guard rate first ok", Decision.Action.ALLOW, rg.check(rq("GET", "/rate").build()).action());
        Decision lim = rg.check(rq("GET", "/rate").build());
        eq("guard rate limited status", 429, lim.status());
        check("guard retry-after header", Long.parseLong(lim.headers().get("Retry-After")) >= 1);
        eq("guard unique request ids", false, ok.requestId().equals(g.check(rq("GET", "/free").build()).requestId()));

        // probes
        LofGuard probe = new LofGuard(cfg(b).probeAction(Decision.Action.TARPIT));
        Decision tp = probe.check(rq("GET", "/.env").build());
        eq("guard probe tarpit", Decision.Action.TARPIT, tp.action());
        eq("guard tarpit delay", 2000L, tp.tarpitMillis());
        eq("guard probe only reported by default", true, g.check(rq("GET", "/wp-admin/setup.php").build()).signals().contains("probe"));
        eq("guard probe not blocked by default", Decision.Action.ALLOW, g.check(rq("GET", "/.git/config").build()).action());
        eq("guard probe via encoded path", Decision.Action.BLOCK, new LofGuard(cfg(b).probeAction(Decision.Action.BLOCK)).check(rq("GET", "/%2e%67it/config").build()).action());

        // limits and waf
        eq("guard max body", Decision.Action.BLOCK, new LofGuard(cfg(b).maxBodyBytes(100)).check(rq("POST", "/x").contentLength(101).build()).action());
        LofGuard wafG = new LofGuard(cfg(b).wafMode(Waf.Mode.BLOCK));
        eq("guard global waf blocks", Decision.Action.BLOCK, wafG.check(rq("GET", "/x").query(Map.of("q", List.of("<script>alert(1)</script>"))).build()).action());
        eq("guard global waf allows normal", Decision.Action.ALLOW, wafG.check(rq("GET", "/x").query(Map.of("q", List.of("hello"))).build()).action());

        // assess
        AtomicInteger calls = new AtomicInteger();
        List<Map<String, Object>> sent = new CopyOnWriteArrayList<>();
        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("decision", "allow");
        LofGuard ag = new LofGuard(cfg(b).assessor(req -> {
            calls.incrementAndGet();
            sent.add(req);
            return resp;
        }));
        eq("guard assess allow", Decision.Action.ALLOW, ag.check(rq("POST", "/money").accountId("cus_1").build()).action());
        eq("guard assess called once", 1, calls.get());
        eq("guard assess request event", "transfer", sent.get(0).get("event"));
        eq("guard assess request user", "cus_1", sent.get(0).get("user_ref"));
        ag.check(rq("GET", "/free").accountId("cus_1").build());
        eq("guard assess not called off money routes", 1, calls.get());
        ag.check(rq("POST", "/money").build());
        eq("guard assess skipped without an account", 1, calls.get());
        resp.put("decision", "deny");
        eq("guard assess deny blocks", Decision.Action.BLOCK, ag.check(rq("POST", "/money").accountId("cus_1").build()).action());
        resp.put("decision", "step_up");
        eq("guard assess step_up challenges", Decision.Action.CHALLENGE, ag.check(rq("POST", "/money").accountId("cus_1").build()).action());
        eq("guard assess step_up passes after challenge", Decision.Action.ALLOW, ag.check(rq("POST", "/money").accountId("cus_1").challengePassed(true).build()).action());
        java.util.List<String> seenPass = new CopyOnWriteArrayList<>();
        LofGuard pg = new LofGuard(cfg(b).assessor(req -> resp).passVerifier(t -> { seenPass.add(t); return t.equals("lofc_good.sig"); }));
        eq("LOF-Challenge-Token header is read and verified", Decision.Action.ALLOW, pg.check(rq("POST", "/money").accountId("cus_1").header("LOF-Challenge-Token", "lofc_good.sig").build()).action());
        eq("the verifier saw the header value", List.of("lofc_good.sig"), seenPass);
        eq("an unverified token does not lift the challenge", Decision.Action.CHALLENGE, pg.check(rq("POST", "/money").accountId("cus_1").header("LOF-Challenge-Token", "lofc_bad.sig").build()).action());

        List<String> warnings = new CopyOnWriteArrayList<>();
        LofGuard slow = new LofGuard(cfg(b).assessTimeoutMs(50).warn(warnings::add).assessor(req -> {
            try {
                Thread.sleep(600);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return resp;
        }));
        eq("guard fails open on timeout (default)", Decision.Action.ALLOW, slow.check(rq("POST", "/money").accountId("c").build()).action());
        check("guard logs a warning when failing open", warnings.size() == 1 && warnings.get(0).contains("failing open"));
        LofGuard closed = new LofGuard(cfg(b).assessTimeoutMs(50).failOpen(false).assessor(req -> {
            throw new LofException(503, "down", "down");
        }));
        Decision cd = closed.check(rq("POST", "/money").accountId("c").build());
        eq("guard fail-closed status", 503, cd.status());
        eq("guard fail-closed action", Decision.Action.BLOCK, cd.action());

        // bundle problems fail open
        LofGuard broken = new LofGuard(new LofGuard.Config().wafMode(Waf.Mode.OFF).bundle(() -> { throw new IllegalStateException("x"); }).warn(warnings::add));
        eq("guard bundle failure fails open", Decision.Action.ALLOW, broken.check(rq("GET", "/blocked").build()).action());

        // csrf
        String sid = "sess-9";
        LofGuard cg = new LofGuard(cfg(b).csrf(SECRET, r -> sid));
        String tok = Csrf.issue(sid, SECRET);
        eq("guard csrf ok", Decision.Action.ALLOW, cg.check(rq("POST", "/x").header("cookie", "a=b; lof_csrf=" + tok).header("x-csrf-token", tok).build()).action());
        eq("guard csrf missing header", Decision.Action.BLOCK, cg.check(rq("POST", "/x").header("cookie", "lof_csrf=" + tok).build()).action());
        eq("guard csrf forged token", Decision.Action.BLOCK, cg.check(rq("POST", "/x").header("cookie", "lof_csrf=abc.def").header("x-csrf-token", "abc.def").build()).action());
        eq("guard csrf not needed on GET", Decision.Action.ALLOW, cg.check(rq("GET", "/x").header("cookie", "a=b").build()).action());
        eq("guard csrf not needed without cookies (bearer clients)", Decision.Action.ALLOW, cg.check(rq("POST", "/x").header("authorization", "Bearer x").build()).action());

        // event queue
        List<List<Map<String, Object>>> batches = new CopyOnWriteArrayList<>();
        LofGuard eg = new LofGuard(cfg(b).eventSink(batches::add));
        GuardRequest er = rq("GET", "/accounts/1001").query(Map.of("token", List.of("secret"))).build();
        eg.recordResponse(er, 404);
        eg.recordResponse(rq("GET", "/accounts/1002").build(), 404);
        eq("guard events queued", 2, eg.pendingEvents());
        eq("guard events flushed", 2, eg.flushEvents());
        eq("guard events queue drained", 0, eg.pendingEvents());
        eq("guard event fields", "/accounts/1001", batches.get(0).get(0).get("path"));
        check("guard event has no query data", !Json.write(batches.get(0)).contains("secret"));
        eq("guard event status is integer", 404L, batches.get(0).get(0).get("status"));
        for (int i = 0; i < 1500; i++) eg.recordResponse(er, 404);
        eq("guard event queue bounded", 1000, eg.pendingEvents());
        LofGuard failing = new LofGuard(cfg(b).eventSink(x -> { throw new LofException(500, "x", "x"); }));
        failing.recordResponse(er, 404);
        eq("guard event sink failure drops batch", 0, failing.flushEvents());
    }

    // ---------------------------------------------------------------- v2 client against a local server

    static void clientV2Tests() throws Exception {
        List<Map<String, String>> seen = new CopyOnWriteArrayList<>();
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.createContext("/", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            Map<String, String> rec = new HashMap<>();
            rec.put("method", ex.getRequestMethod());
            rec.put("path", ex.getRequestURI().toString());
            rec.put("body", body);
            rec.put("idem", String.valueOf(ex.getRequestHeaders().getFirst("Idempotency-Key")));
            rec.put("inm", String.valueOf(ex.getRequestHeaders().getFirst("If-None-Match")));
            seen.add(rec);
            String path = ex.getRequestURI().getPath();
            int status = 200;
            String ctype = "application/json";
            String resp = "{\"ok\":true}";
            if (path.endsWith("/download")) {
                ctype = "application/xml";
                resp = "<report/>";
            } else if (path.endsWith("/audit/export")) {
                ctype = "application/x-ndjson";
                resp = "{\"seq\":1}\n{\"seq\":2}\n";
            } else if (path.endsWith("/api/v1/lof/webhooks") && ex.getRequestMethod().equals("GET")) {
                resp = "[{\"id\":\"wh_1\"}]";
            } else if (path.endsWith("/net/policy-bundle")) {
                if ("\"v1\"".equals(ex.getRequestHeaders().getFirst("If-None-Match"))) {
                    status = 304;
                    resp = "";
                } else {
                    ex.getResponseHeaders().add("ETag", "\"v1\"");
                }
            } else if (path.endsWith("/vault/detokenize")) {
                status = 403;
                resp = "{\"error\":{\"code\":\"scope_required\",\"message\":\"needs lof_vault\"}}";
            }
            byte[] out = resp.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", ctype);
            if (status == 304) ex.sendResponseHeaders(304, -1);
            else {
                ex.sendResponseHeaders(status, out.length);
                ex.getResponseBody().write(out);
            }
            ex.close();
        });
        srv.start();
        try {
            String base = "http://127.0.0.1:" + srv.getAddress().getPort();
            LofClient c = new LofClient("ljk_" + "test1234_" + "x".repeat(32), base).baseDelay(java.time.Duration.ofMillis(1)).maxRetries(0);
            String pre = "/api/v1/lof/";
            c.cases().list("open", 20, 0);
            eq("cases list path", pre + "cases?status=open&limit=20", seen.get(seen.size() - 1).get("path"));
            c.cases().list(null, 0, 0);
            eq("cases list bare", pre + "cases", seen.get(seen.size() - 1).get("path"));
            c.cases().get("cas_1");
            eq("cases get", "GET " + pre + "cases/cas_1", last(seen));
            c.cases().assign("cas_1", "ops@example.ng");
            eq("cases assign", "POST " + pre + "cases/cas_1/assign", last(seen));
            eq("cases assign body", "{\"assignee_email\":\"ops@example.ng\"}", seen.get(seen.size() - 1).get("body"));
            c.cases().note("cas_1", "called customer");
            eq("cases note path", pre + "cases/cas_1/notes", seen.get(seen.size() - 1).get("path"));
            c.cases().resolve("cas_1", "confirmed_fraud", "mule account", true, "mule");
            eq("cases resolve body", "{\"resolution\":\"confirmed_fraud\",\"note\":\"mule account\",\"category\":\"mule\",\"report_to_consortium\":true}",
                    seen.get(seen.size() - 1).get("body"));
            check("cases write sends idempotency key", seen.get(seen.size() - 1).get("idem").length() >= 32);
            c.reportDrafts().str(List.of("cas_1", "cas_2"), "Structured deposits");
            eq("reports str body", "{\"case_ids\":[\"cas_1\",\"cas_2\"],\"narrative\":\"Structured deposits\"}", seen.get(seen.size() - 1).get("body"));
            c.reportDrafts().ctr("2026-12-01", "2026-12-31");
            eq("reports ctr path", pre + "reports/ctr", seen.get(seen.size() - 1).get("path"));
            eq("reports download is raw text", "<report/>", c.reportDrafts().download("rep_1", "xml"));
            eq("reports download path", pre + "reports/rep_1/download?format=xml", seen.get(seen.size() - 1).get("path"));
            throwsOf("reports download format validated", IllegalArgumentException.class, () -> c.reportDrafts().download("rep_1", "pdf"));
            eq("webhooks list wraps arrays", "wh_1", map(list(c.webhooks().list().get("results")).get(0)).get("id"));
            c.webhooks().create("https://example.ng/hook", List.of("case.opened"));
            eq("webhooks create body", "{\"url\":\"https://example.ng/hook\",\"events\":[\"case.opened\"]}", seen.get(seen.size() - 1).get("body"));
            c.webhooks().delete("wh_1");
            eq("webhooks delete uses DELETE", "DELETE " + pre + "webhooks/wh_1", last(seen));
            eq("webhooks delete sends no body", "", seen.get(seen.size() - 1).get("body"));
            c.webhooks().test("wh_1");
            eq("webhooks test", "POST " + pre + "webhooks/wh_1/test", last(seen));
            c.webhooks().deliveries("wh_1");
            eq("webhooks deliveries", "GET " + pre + "webhooks/wh_1/deliveries", last(seen));
            String hdr = LofCrypto.signWebhook("whsec_x", "{}", 1000);
            eq("webhooks verify alias", true, c.webhooks().verify("whsec_x", "{}", hdr, 1100));
            eq("webhooks verify stale", false, c.webhooks().verify("whsec_x", "{}", hdr, 5000));
            c.screen("Ada Obi", "person", "1980-01-01", "NG", 90);
            eq("screen body", "{\"name\":\"Ada Obi\",\"kind\":\"person\",\"dob\":\"1980-01-01\",\"country\":\"NG\",\"threshold\":90}", seen.get(seen.size() - 1).get("body"));
            c.screen("Ada Obi", "person", null, null, null);
            eq("screen optional fields omitted", "{\"name\":\"Ada Obi\",\"kind\":\"person\"}", seen.get(seen.size() - 1).get("body"));
            throwsOf("screen needs a name", IllegalArgumentException.class, () -> c.screen(" ", "person", null, null, null));
            c.screenLists().create("watch", List.of(Map.of("name", "X Y")));
            eq("screen lists create", pre + "screen/lists", seen.get(seen.size() - 1).get("path"));
            c.screenLists().delete("lst_1");
            eq("screen lists delete", "DELETE " + pre + "screen/lists/lst_1", last(seen));
            c.screenStatus();
            eq("screen status", pre + "screen/status", seen.get(seen.size() - 1).get("path"));
            c.vault().tokenize("bvn", "22212345678");
            eq("vault tokenize body", "{\"kind\":\"bvn\",\"value\":\"22212345678\"}", seen.get(seen.size() - 1).get("body"));
            throwsOf("vault detokenize needs a reason", IllegalArgumentException.class, () -> c.vault().detokenize("lofv_x", " "));
            try {
                c.vault().detokenize("lofv_x", "dispute 123");
                TestRunner.failures.add("detokenize should surface 403");
            } catch (LofException e) {
                eq("vault detokenize scope error code", "scope_required", e.code());
            }
            c.vault().delete("lofv_x");
            eq("vault delete uses DELETE", "DELETE " + pre + "vault/lofv_x", last(seen));
            c.vault().stats();
            eq("vault stats", pre + "vault/stats", seen.get(seen.size() - 1).get("path"));
            c.audit().append("admin", "limit_change", "cus_1", Map.of("to", 5L), 1700000000L);
            eq("audit append body", "{\"actor\":\"admin\",\"action\":\"limit_change\",\"target\":\"cus_1\",\"data\":{\"to\":5},\"at\":1700000000}", seen.get(seen.size() - 1).get("body"));
            c.audit().list(10, 50);
            eq("audit list", pre + "audit/events?from_seq=10&limit=50", seen.get(seen.size() - 1).get("path"));
            c.audit().verify();
            eq("audit verify", pre + "audit/verify", seen.get(seen.size() - 1).get("path"));
            eq("audit export raw lines", "{\"seq\":1}\n{\"seq\":2}\n", c.audit().export(1));
            eq("audit local verify via client", true, c.audit().verifyChain(vectorChain()).ok);
            c.rules().create(Map.of("name", "r"));
            c.rules().update("rul_1", Map.of("name", "r2"));
            eq("rules update uses PUT", "PUT " + pre + "rules/rul_1", last(seen));
            c.rules().delete("rul_1");
            eq("rules delete", "DELETE " + pre + "rules/rul_1", last(seen));
            c.rules().test(Map.of("name", "r"), Map.of("event", "login"));
            eq("rules test body", "{\"rule\":{\"name\":\"r\"},\"request\":{\"event\":\"login\"}}", seen.get(seen.size() - 1).get("body"));
            c.rules().list();
            eq("rules list", pre + "rules", seen.get(seen.size() - 1).get("path"));
            c.createBundleKey();
            eq("bundle key", "POST " + pre + "net/bundle-key", last(seen));
            LofClient.Raw first = c.policyBundle(null);
            eq("policy bundle 200", 200, first.status());
            eq("policy bundle etag header", "\"v1\"", first.header("ETag"));
            eq("policy bundle conditional 304", 304, c.policyBundle("\"v1\"").status());
            eq("policy bundle sends If-None-Match", "\"v1\"", seen.get(seen.size() - 1).get("inm"));
            c.netEvents(List.of(Map.of("ip", "1.2.3.4", "path", "/x", "status", 404L, "ua", "u", "at", 1L)));
            eq("net events", pre + "net/events", seen.get(seen.size() - 1).get("path"));
            throwsOf("net events batch bound", IllegalArgumentException.class, () -> c.netEvents(java.util.Collections.nCopies(501, new LinkedHashMap<String, Object>())));
            throwsOf("case id required", IllegalArgumentException.class, () -> c.cases().get(""));
            c.cases().get("a/b c");
            eq("ids are url-encoded", pre + "cases/a%2Fb%20c", seen.get(seen.size() - 1).get("path"));
        } finally {
            srv.stop(0);
        }
    }

    static String last(List<Map<String, String>> seen) {
        Map<String, String> s = seen.get(seen.size() - 1);
        return s.get("method") + " " + s.get("path");
    }

    @SuppressWarnings("unchecked")
    static List<Object> list(Object o) { return (List<Object>) o; }

    @SuppressWarnings("unchecked")
    static Map<String, Object> map(Object o) { return (Map<String, Object>) o; }

    static void bundleSourceTests() throws Exception {
        Map<String, Object> good = obj("{\"version\":1,\"routes\":[{\"pattern\":\"/p\",\"rules\":{\"ip_deny\":[\"203.0.113.9\"]}}]}");
        good.put("signature", PolicyBundle.sign(good, BUNDLE_KEY));
        AtomicInteger mode = new AtomicInteger(0); // 0 serve good, 1 serve forged, 2 serve 500
        AtomicInteger conditional = new AtomicInteger();
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.createContext("/", ex -> {
            ex.getRequestBody().readAllBytes();
            String inm = ex.getRequestHeaders().getFirst("If-None-Match");
            int status = 200;
            String resp;
            if (mode.get() == 2) {
                status = 500;
                resp = "{}";
            } else if (mode.get() == 1) {
                Map<String, Object> forged = new LinkedHashMap<>(good);
                forged.put("routes", List.of());
                resp = Json.write(forged);
            } else if ("\"b1\"".equals(inm)) {
                conditional.incrementAndGet();
                status = 304;
                resp = "";
            } else {
                resp = Json.write(good);
                ex.getResponseHeaders().add("ETag", "\"b1\"");
            }
            byte[] out = resp.getBytes(StandardCharsets.UTF_8);
            if (status == 304) ex.sendResponseHeaders(304, -1);
            else {
                ex.sendResponseHeaders(status, out.length);
                ex.getResponseBody().write(out);
            }
            ex.close();
        });
        srv.start();
        try {
            LofClient c = new LofClient("ljk_" + "test1234_" + "x".repeat(32), "http://127.0.0.1:" + srv.getAddress().getPort())
                    .baseDelay(java.time.Duration.ofMillis(1)).maxRetries(0);
            AtomicLong now = new AtomicLong(0);
            List<String> warns = new CopyOnWriteArrayList<>();
            BundleSource src = new BundleSource(c, BUNDLE_KEY, 60_000, now::get, warns::add);
            PolicyBundle b1 = src.get();
            check("bundle source fetches and verifies", b1 != null && b1.routes().size() == 1);
            eq("bundle source caches within ttl", true, src.get() == b1);
            now.set(61_000);
            eq("bundle source revalidates with etag (304 keeps copy)", true, src.get() == b1);
            eq("bundle source used If-None-Match", 1, conditional.get());
            mode.set(1);
            now.set(200_000);
            eq("forged bundle is rejected, last good kept", true, src.get() == b1);
            check("forged bundle warns", warns.size() == 1);
            mode.set(2);
            now.set(400_000);
            eq("server error keeps last good (fail open)", true, src.get() == b1);
            BundleSource fresh = new BundleSource(c, BUNDLE_KEY, 60_000, now::get, warns::add);
            eq("no good bundle yet and server down: null (no per-route rules)", true, fresh.get() == null);
            LofGuard g = new LofGuard(new LofGuard.Config().bundle(src).wafMode(Waf.Mode.OFF));
            eq("guard enforces bundle from source", Decision.Action.BLOCK, g.check(rq("GET", "/p").build()).action());
            LofGuard.Config viaClient = new LofGuard.Config().client(c, BUNDLE_KEY).wafMode(Waf.Mode.OFF);
            check("guard config wires client", new LofGuard(viaClient) != null);
        } finally {
            srv.stop(0);
        }
    }

    // ---------------------------------------------------------------- extras

    static void extrasTests() {
        String key = "ljk_" + "test1234_" + "x".repeat(32);
        check("redact api key", !Redactor.redact("calling with " + key + " now").contains("x".repeat(10)));
        eq("redact bearer", "Authorization: [redacted]", Redactor.redact("Authorization: Bearer abcdef1234567890"));
        eq("redact bearer inline", "sent Bearer [redacted] ok", Redactor.redact("sent Bearer abcdef1234567890 ok"));
        check("redact jwt", Redactor.redact("t=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF123").contains("[jwt redacted]"));
        eq("redact email", "mail a***@example.ng sent", Redactor.redact("mail ada@example.ng sent"));
        eq("redact phone local", "call +234803****567 now", Redactor.redact("call 08031234567 now"));
        eq("redact phone intl", "call +234803****567 now", Redactor.redact("call +2348031234567 now"));
        eq("redact bvn-shaped in prose", "my number 222*****678 seen", Redactor.redact("my number 22212345678 seen"));
        eq("redact 11 digits", "id 222*****678", Redactor.redact("id 22212345678"));
        check("redact luhn card", Redactor.redact("card 4111 1111 1111 1111 paid").contains("[card ****1111]"));
        check("redact dashed card", Redactor.redact("card 4111-1111-1111-1111 paid").contains("[card ****1111]"));
        eq("non-luhn long number untouched", "ref 1234567890123456", Redactor.redact("ref 1234567890123456"));
        eq("redact json secret key", "{\"user\":\"u1\",\"pin\":\"[redacted]\"}", Redactor.redact("{\"user\":\"u1\",\"pin\":\"1234\"}"));
        eq("redact kv pairs", "login password=[redacted] user=u1", Redactor.redact("login password=hunter2 user=u1"));
        eq("redact keeps harmless text", "Transfer of 12500 kobo to ref ABC", Redactor.redact("Transfer of 12500 kobo to ref ABC"));
        eq("redact null", null, Redactor.redact(null));
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("user", "ada@example.ng");
        m.put("api_key", "whatever");
        m.put("nested", List.of(Map.of("note", "call 08031234567", "token", "t")));
        Map<String, Object> out = map(Redactor.redactValue(m));
        eq("redact map sensitive key", "[redacted]", out.get("api_key"));
        eq("redact map string value", "a***@example.ng", out.get("user"));
        eq("redact map nested", "call +234803****567", map(list(out.get("nested")).get(0)).get("note"));
        eq("redact map nested sensitive key", "[redacted]", map(list(out.get("nested")).get(0)).get("token"));

        // MoneyJdbc
        List<String> calls = new ArrayList<>();
        PreparedStatement ps = (PreparedStatement) Proxy.newProxyInstance(V2Tests.class.getClassLoader(), new Class<?>[] {PreparedStatement.class},
                (proxy, method, args) -> {
                    calls.add(method.getName() + ":" + Arrays.toString(args));
                    return null;
                });
        try {
            MoneyJdbc.setKobo(ps, 1, 250000L);
            MoneyJdbc.setKobo(ps, 2, 5);
            MoneyJdbc.setKobo(ps, 3, (Object) Integer.valueOf(7));
            MoneyJdbc.setKobo(ps, 4, new BigDecimal("1200"));
            MoneyJdbc.setKobo(ps, 5, BigInteger.TEN);
        } catch (java.sql.SQLException e) {
            TestRunner.failures.add("jdbc set: " + e);
        }
        eq("jdbc long goes to setLong", "setLong:[1, 250000]", calls.get(0));
        eq("jdbc int widens to long", "setLong:[2, 5]", calls.get(1));
        eq("jdbc Integer object", "setLong:[3, 7]", calls.get(2));
        eq("jdbc whole BigDecimal", "setLong:[4, 1200]", calls.get(3));
        eq("jdbc BigInteger", "setLong:[5, 10]", calls.get(4));
        throwsOf("jdbc refuses double", IllegalArgumentException.class, () -> MoneyJdbc.setKobo(ps, 1, 12.5));
        throwsOf("jdbc refuses whole double", IllegalArgumentException.class, () -> MoneyJdbc.setKobo(ps, 1, 100.0));
        throwsOf("jdbc refuses float", IllegalArgumentException.class, () -> MoneyJdbc.setKobo(ps, 1, 1.5f));
        throwsOf("jdbc refuses boxed Double", IllegalArgumentException.class, () -> MoneyJdbc.setKobo(ps, 1, (Object) Double.valueOf(1.0)));
        throwsOf("jdbc refuses fractional BigDecimal", IllegalArgumentException.class, () -> MoneyJdbc.setKobo(ps, 1, new BigDecimal("12.50")));
        throwsOf("jdbc refuses String", IllegalArgumentException.class, () -> MoneyJdbc.setKobo(ps, 1, "100"));
        throwsOf("jdbc refuses huge BigInteger", IllegalArgumentException.class, () -> MoneyJdbc.setKobo(ps, 1, BigInteger.TWO.pow(70)));
        Map<String, Object> row = new HashMap<>();
        row.put("amt", 1250L);
        row.put("bal", new BigDecimal("500"));
        row.put("bad", 12.5d);
        row.put("frac", new BigDecimal("1.25"));
        row.put("nul", null);
        InvocationHandler rsh = (proxy, method, args) -> row.get((String) args[0]);
        ResultSet rs = (ResultSet) Proxy.newProxyInstance(V2Tests.class.getClassLoader(), new Class<?>[] {ResultSet.class}, rsh);
        try {
            eq("jdbc get long", 1250L, MoneyJdbc.getKobo(rs, "amt"));
            eq("jdbc get whole decimal", 500L, MoneyJdbc.getKobo(rs, "bal"));
        } catch (java.sql.SQLException e) {
            TestRunner.failures.add("jdbc get: " + e);
        }
        throwsOf("jdbc get refuses double column", IllegalArgumentException.class, () -> MoneyJdbc.getKobo(rs, "bad"));
        throwsOf("jdbc get refuses fractional decimal", IllegalArgumentException.class, () -> MoneyJdbc.getKobo(rs, "frac"));
        throwsOf("jdbc get refuses NULL", IllegalStateException.class, () -> MoneyJdbc.getKobo(rs, "nul"));

        // IdempotencyGuard
        AtomicLong now = new AtomicLong(1000);
        IdempotencyGuard ig = new IdempotencyGuard(new IdempotencyGuard.MemoryStore(), 100, now::get);
        AtomicInteger runs = new AtomicInteger();
        IdempotencyGuard.Outcome o1 = ig.execute("k1", "POST /pay {a:1}", () -> "result-" + runs.incrementAndGet());
        eq("idem first runs", "result-1", o1.result);
        eq("idem first not replayed", false, o1.replayed);
        IdempotencyGuard.Outcome o2 = ig.execute("k1", "POST /pay {a:1}", () -> "result-" + runs.incrementAndGet());
        eq("idem repeat replays stored result", "result-1", o2.result);
        eq("idem repeat flagged", true, o2.replayed);
        eq("idem operation ran once", 1, runs.get());
        try {
            ig.execute("k1", "POST /pay {a:2}", () -> "x");
            TestRunner.failures.add("idem different request should throw");
        } catch (IdempotencyGuard.IdempotencyException e) {
            eq("idem key reuse refused (not in flight)", false, e.inFlight());
        }
        throwsOf("idem failure propagates", IllegalStateException.class, () -> ig.execute("k2", "r", () -> { throw new IllegalStateException("boom"); }));
        eq("idem failure releases key", "ok", ig.execute("k2", "r", () -> "ok").result);
        IdempotencyGuard.MemoryStore ms = new IdempotencyGuard.MemoryStore();
        IdempotencyGuard ig2 = new IdempotencyGuard(ms, 100, now::get);
        try {
            ig2.execute("k3", "r", () -> {
                try {
                    ig2.execute("k3", "r", () -> "inner");
                } catch (IdempotencyGuard.IdempotencyException e) {
                    eq("idem duplicate while running is in-flight", true, e.inFlight());
                }
                return "outer";
            });
        } catch (RuntimeException e) {
            TestRunner.failures.add("idem nested: " + e);
        }
        now.set(1000 + 101);
        eq("idem expires after ttl", 2, Integer.parseInt(ig.execute("k1", "POST /pay {a:1}", () -> "2").result));
        throwsOf("idem needs a key", IllegalArgumentException.class, () -> ig.execute("", "r", () -> "x"));
        // many threads, one key: exactly one execution
        IdempotencyGuard ig3 = new IdempotencyGuard(new IdempotencyGuard.MemoryStore());
        AtomicInteger execs = new AtomicInteger();
        Thread[] ts = new Thread[8];
        for (int i = 0; i < ts.length; i++) {
            ts[i] = new Thread(() -> {
                try {
                    ig3.execute("same", "r", () -> {
                        execs.incrementAndGet();
                        try {
                            Thread.sleep(50);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                        return "done";
                    });
                } catch (IdempotencyGuard.IdempotencyException ignored) {
                    // in flight: the caller would retry
                }
            });
            ts[i].start();
        }
        for (Thread t : ts) {
            try {
                t.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        eq("idem concurrent callers execute once", 1, execs.get());
    }
}
