package cc.linearjeph.lof;

import static cc.linearjeph.lof.TestRunner.check;
import static cc.linearjeph.lof.TestRunner.eq;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.spec.SecretKeySpec;

/**
 * Runs the shared cross-language vectors: docs/lof/vectors-v2.json (canonical JSON, JWT, session, CSRF, request
 * signing, bundle signature, audit chain, glob) and docs/lof/vectors-v2-firewall.json (signatures, globs, evaluation).
 * Falls back to the package-local copy in src/test/resources when the monorepo docs are not next to the package.
 */
final class VectorsV2Tests {
    private VectorsV2Tests() {}

    static String load(String name) throws IOException {
        for (String dir : new String[] {"../../docs/lof/", "docs/lof/"}) {
            Path p = Path.of(dir + name);
            if (Files.exists(p)) return Files.readString(p, StandardCharsets.UTF_8);
        }
        try (InputStream in = VectorsV2Tests.class.getResourceAsStream("/" + name)) {
            if (in == null) throw new IllegalStateException(name + " not found in docs/lof or test resources");
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    static byte[] b(String s) { return s.getBytes(StandardCharsets.UTF_8); }

    static void run() throws Exception {
        Map<String, Object> v = Json.readObject(load("vectors-v2.json"));
        canonical(v);
        jwt(TestRunner.map(v.get("jwt")));
        session(TestRunner.map(v.get("session")));
        csrf(TestRunner.map(v.get("csrf")));
        requestSigning(TestRunner.map(v.get("request_signing")));
        bundle(TestRunner.map(v.get("bundle")));
        audit(TestRunner.map(v.get("audit_chain")));
        for (Object o : TestRunner.list(v.get("glob"))) {
            Map<String, Object> c = TestRunner.map(o);
            eq("v2 glob " + c.get("pattern") + " " + c.get("path"), c.get("match"), Firewall.globMatch((String) c.get("pattern"), (String) c.get("path")));
        }
        firewall(Json.readObject(load("vectors-v2-firewall.json")));
    }

    static void canonical(Map<String, Object> v) {
        for (Object o : TestRunner.list(v.get("canonical_json"))) {
            Map<String, Object> c = TestRunner.map(o);
            eq("v2 canonical " + c.get("canonical"), c.get("canonical"), Canonical.json(c.get("input")));
        }
        for (Object o : TestRunner.list(v.get("canonical_json_invalid"))) {
            Map<String, Object> c = TestRunner.map(o);
            boolean refused;
            try {
                Canonical.json(Json.read((String) c.get("input_json")));
                refused = false;
            } catch (IllegalArgumentException e) {
                refused = true;
            }
            check("v2 canonical refuses " + c.get("input_json"), refused);
        }
    }

    static java.security.Key pubKey(String pem) throws Exception {
        String body = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
        X509EncodedKeySpec spec = new X509EncodedKeySpec(Base64.getDecoder().decode(body));
        for (String alg : new String[] {"RSA", "EC", "Ed25519"}) {
            try {
                PublicKey k = KeyFactory.getInstance(alg).generatePublic(spec);
                return k;
            } catch (java.security.spec.InvalidKeySpecException ignored) {
                // try the next algorithm
            }
        }
        throw new IllegalStateException("unparseable pem");
    }

    static void jwt(Map<String, Object> j) throws Exception {
        for (Object o : TestRunner.list(j.get("cases"))) {
            Map<String, Object> c = TestRunner.map(o);
            String name = "v2 jwt " + c.get("name");
            Map<String, Object> key = TestRunner.map(c.get("key"));
            Map<String, Object> opt = TestRunner.map(c.get("options"));
            Jwt.Keys keys;
            switch ((String) key.get("type")) {
                case "hmac": keys = Jwt.Keys.of(new SecretKeySpec(b((String) key.get("value")), "HmacSHA256")); break;
                case "public_pem": keys = Jwt.Keys.of(pubKey((String) key.get("pem"))); break;
                default: {
                    Map<String, java.security.Key> m = new LinkedHashMap<>();
                    for (Map.Entry<String, Object> e : TestRunner.map(key.get("keys")).entrySet()) {
                        m.put(e.getKey(), new SecretKeySpec(b((String) e.getValue()), "HmacSHA256"));
                    }
                    keys = Jwt.Keys.ofKids(m);
                }
            }
            long now = TestRunner.lng(opt.get("now"));
            Jwt.Options jo = new Jwt.Options().clock(() -> now);
            List<String> algs = new ArrayList<>();
            for (Object a : TestRunner.list(opt.get("algorithms"))) algs.add((String) a);
            Map<String, Object> expect = TestRunner.map(c.get("expect"));
            Map<String, Object> got = null;
            String code = null;
            try {
                jo.algorithms(algs.toArray(new String[0]));
                if (opt.get("issuer") != null) jo.issuer((String) opt.get("issuer"));
                if (opt.get("audience") != null) jo.audience((String) opt.get("audience"));
                if (opt.get("leeway") != null) jo.leeway(TestRunner.lng(opt.get("leeway")));
                if (opt.get("max_age") != null) jo.maxAge(TestRunner.lng(opt.get("max_age")));
                got = Jwt.verify((String) c.get("token"), keys, jo);
            } catch (Jwt.JwtException e) {
                code = e.code();
            } catch (IllegalArgumentException e) {
                code = "jwt_alg_not_allowed";
            }
            if (Boolean.TRUE.equals(expect.get("ok"))) {
                eq(name, Canonical.json(expect.get("payload")), got == null ? "rejected:" + code : Canonical.json(got));
            } else {
                eq(name, expect.get("code"), got != null ? "accepted" : code);
            }
        }
    }

    static void session(Map<String, Object> s) {
        byte[] secret = b((String) s.get("secret"));
        for (Object o : TestRunner.list(s.get("cases"))) {
            Map<String, Object> c = TestRunner.map(o);
            String token = (String) c.get("token");
            if (c.get("now") != null) {
                eq("v2 session sign " + token.substring(0, 20), token,
                        Session.sign((String) c.get("value"), secret, TestRunner.lng(c.get("ttl")), TestRunner.lng(c.get("now"))));
            }
            Map<String, Object> e = TestRunner.map(c.get("expect"));
            java.util.Optional<Session.Claims> got = Session.verifyClaims(token, secret, TestRunner.lng(c.get("verify_at")));
            eq("v2 session verify ok " + token.substring(token.length() - 6), e.get("ok"), got.isPresent());
            if (Boolean.TRUE.equals(e.get("ok")) && got.isPresent()) {
                eq("v2 session claims", e.get("value") + "|" + e.get("iat") + "|" + e.get("exp"),
                        got.get().value() + "|" + got.get().iat() + "|" + got.get().exp());
            }
        }
    }

    static void csrf(Map<String, Object> s) {
        byte[] secret = b((String) s.get("secret"));
        for (Object o : TestRunner.list(s.get("cases"))) {
            Map<String, Object> c = TestRunner.map(o);
            eq("v2 csrf issue", c.get("token"), Csrf.issue((String) c.get("session_id"), secret, (String) c.get("nonce")));
            eq("v2 csrf verify " + c.get("verify_session_id"), c.get("valid"),
                    Csrf.verify((String) c.get("token"), (String) c.get("verify_session_id"), secret));
        }
    }

    static void requestSigning(Map<String, Object> s) {
        byte[] secret = b((String) s.get("secret"));
        for (Object o : TestRunner.list(s.get("cases"))) {
            Map<String, Object> c = TestRunner.map(o);
            String m = (String) c.get("method");
            String p = (String) c.get("path");
            byte[] body = b((String) c.get("body"));
            long t = TestRunner.lng(c.get("t"));
            eq("v2 request sign " + m + p, c.get("valid"),
                    RequestSigning.verify(secret, m, p, body, (String) c.get("header"), TestRunner.lng(c.get("verify_at")), 300));
            if (Boolean.TRUE.equals(c.get("valid"))) eq("v2 request header " + p, c.get("header"), RequestSigning.sign(secret, m, p, body, t));
        }
    }

    static void bundle(Map<String, Object> b) {
        Map<String, Object> bundle = TestRunner.map(b.get("bundle"));
        String key = (String) b.get("key");
        Map<String, Object> body = new LinkedHashMap<>(bundle);
        body.remove("signature");
        eq("v2 bundle canonical", b.get("canonical"), Canonical.json(body));
        eq("v2 bundle signature", bundle.get("signature"), PolicyBundle.sign(bundle, key));
        check("v2 bundle verifies", PolicyBundle.verifySignature(bundle, key));
        Map<String, Object> tampered = new LinkedHashMap<>(bundle);
        tampered.put("version", 43L);
        eq("v2 bundle tampered", b.get("tampered_valid"), PolicyBundle.verifySignature(tampered, key));
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> events(Object o) { return (List<Map<String, Object>>) o; }

    static void audit(Map<String, Object> a) {
        List<Map<String, Object>> ev = events(a.get("events"));
        AuditChain.Verification ok = AuditChain.verifyChain(ev);
        check("v2 audit intact", ok.ok);
        eq("v2 audit head", a.get("head_hash"), ok.headHash);
        eq("v2 audit genesis", a.get("genesis"), AuditChain.GENESIS);
        for (Map<String, Object> e : ev) eq("v2 audit hash seq " + e.get("seq"), e.get("hash"), AuditChain.hash((String) e.get("prev_hash"), e));
        AuditChain.Verification t = AuditChain.verifyChain(events(a.get("tampered_events")));
        eq("v2 audit tampered", a.get("tampered_first_bad_seq"), t.ok ? null : (Object) t.firstBadSeq);
        AuditChain.Verification g = AuditChain.verifyChain(events(a.get("gap_events")));
        eq("v2 audit gap", a.get("gap_first_bad_seq"), g.ok ? null : (Object) g.firstBadSeq);
    }

    static void firewall(Map<String, Object> f) {
        String key = (String) f.get("bundle_key");
        for (Object o : TestRunner.list(f.get("signature_cases"))) {
            Map<String, Object> c = TestRunner.map(o);
            Map<String, Object> bundle = TestRunner.map(c.get("bundle"));
            Map<String, Object> body = new LinkedHashMap<>(bundle);
            body.remove("signature");
            eq("fw sig canonical " + c.get("name"), c.get("canonical"), Canonical.json(body));
            eq("fw sig " + c.get("name"), c.get("valid"), PolicyBundle.verifySignature(bundle, (String) c.get("key")));
        }
        Map<String, Object> bundles = TestRunner.map(f.get("bundles"));
        for (Map.Entry<String, Object> e : bundles.entrySet()) {
            check("fw bundle signature " + e.getKey(), PolicyBundle.verifySignature(TestRunner.map(e.getValue()), key));
        }
        for (Object o : TestRunner.list(f.get("glob_cases"))) {
            Map<String, Object> c = TestRunner.map(o);
            eq("fw glob " + c.get("pattern") + " " + c.get("path"), c.get("match"), Firewall.globMatch((String) c.get("pattern"), (String) c.get("path")));
        }
        for (Object o : TestRunner.list(f.get("cases"))) {
            Map<String, Object> c = TestRunner.map(o);
            Firewall.Result r = Firewall.evaluate(TestRunner.map(bundles.get((String) c.get("bundle"))), TestRunner.map(c.get("request")));
            Map<String, Object> e = TestRunner.map(c.get("expect"));
            eq("fw case " + c.get("name"), e.get("decision") + "|" + e.get("rule") + "|" + e.get("reason"),
                    r.decision() + "|" + r.rule() + "|" + r.reason());
        }
    }
}
