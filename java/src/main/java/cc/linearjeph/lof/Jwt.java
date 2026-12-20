package cc.linearjeph.lof;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.LongSupplier;
import javax.crypto.SecretKey;

/**
 * JWT (JWS compact) verify and sign using only the JCA: HS256, RS256, ES256 and EdDSA (Ed25519).
 *
 * <p>Defences, all on by default: a required algorithm allowlist that can never contain {@code none};
 * the token {@code alg} must be in the allowlist AND match the key type (an RSA public key is never used
 * as an HMAC secret); {@code crit} is rejected; tokens over 8 KiB are rejected; {@code exp} is required;
 * {@code kid} must resolve in the key set; HMAC secrets under 32 bytes and RSA keys under 2048 bits are refused.
 */
public final class Jwt {
    public static final int MAX_TOKEN_CHARS = 8192;
    private static final Set<String> SUPPORTED = Set.of("HS256", "RS256", "ES256", "EdDSA");

    private Jwt() {}

    /** Verification failure. {@link #reason()} is a stable machine code; never shown to end users. */
    public static final class JwtException extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final String reason;

        public JwtException(String reason) {
            super("jwt rejected: " + reason);
            this.reason = reason;
        }

        public String reason() { return reason; }

        /** The contract error code shared by every SDK (vectors-v2 {@code jwt.cases[].expect.code}). */
        public String code() {
            switch (reason) {
                case "expired": return "jwt_expired";
                case "too_old": return "jwt_max_age";
                case "bad_signature": return "jwt_bad_signature";
                case "alg_not_allowed": case "alg_missing": return "jwt_alg_not_allowed";
                case "crit_not_supported": return "jwt_crit";
                case "too_large": return "jwt_too_large";
                case "key_mismatch": return "jwt_key_mismatch";
                case "key_not_found": return "jwt_unknown_kid";
                case "bad_issuer": case "bad_audience": case "exp_missing": return "jwt_claim";
                default: return reason.startsWith("claim_") || reason.startsWith("iat") || reason.startsWith("nbf")
                        || reason.equals("not_yet_valid") ? "jwt_claim" : "jwt_malformed";
            }
        }
    }

    /** Verification keys: one key, or a {@code kid -> key} map for rotation. */
    public static final class Keys {
        private final Map<String, Key> byKid;
        private final Key single;

        private Keys(Map<String, Key> byKid, Key single) {
            this.byKid = byKid;
            this.single = single;
        }

        public static Keys of(Key key) {
            if (key == null) throw new IllegalArgumentException("key required");
            return new Keys(Collections.emptyMap(), key);
        }

        public static Keys ofKids(Map<String, ? extends Key> keys) {
            if (keys == null || keys.isEmpty()) throw new IllegalArgumentException("keys required");
            return new Keys(new LinkedHashMap<>(keys), null);
        }

        Key find(String kid) {
            if (single != null) return single;
            return kid == null ? null : byKid.get(kid);
        }
    }

    /** Verification options. {@link #algorithms} is mandatory. */
    public static final class Options {
        private final Set<String> algorithms = new LinkedHashSet<>();
        private String issuer;
        private final Set<String> audience = new LinkedHashSet<>();
        private long maxAgeS;
        private long leewayS;
        private boolean requireExp = true;
        private LongSupplier clock = () -> System.currentTimeMillis() / 1000;

        public Options algorithms(String... algs) {
            for (String a : algs) {
                if (a == null || a.equalsIgnoreCase("none") || !SUPPORTED.contains(a)) {
                    throw new IllegalArgumentException("algorithm not allowed: " + a);
                }
                algorithms.add(a);
            }
            return this;
        }

        public Options issuer(String iss) { this.issuer = iss; return this; }

        public Options audience(String... aud) { audience.addAll(Arrays.asList(aud)); return this; }

        /** Reject tokens whose iat is older than this many seconds (iat then becomes required). */
        public Options maxAge(long seconds) { this.maxAgeS = seconds; return this; }

        /** Clock skew allowance, 0..60 seconds. */
        public Options leeway(long seconds) {
            if (seconds < 0 || seconds > 60) throw new IllegalArgumentException("leeway must be 0..60 seconds");
            this.leewayS = seconds;
            return this;
        }

        public Options requireExp(boolean b) { this.requireExp = b; return this; }

        public Options clock(LongSupplier unixSeconds) { this.clock = unixSeconds; return this; }
    }

    // ---- verify ----

    public static Map<String, Object> verify(String token, Keys keys, Options o) {
        if (o == null || o.algorithms.isEmpty()) throw new IllegalArgumentException("an algorithm allowlist is required");
        if (keys == null) throw new IllegalArgumentException("keys required");
        if (token == null || token.isEmpty()) throw new JwtException("empty");
        if (token.length() > MAX_TOKEN_CHARS) throw new JwtException("too_large");
        String[] p = token.split("\\.", -1);
        if (p.length != 3 || p[0].isEmpty() || p[1].isEmpty()) throw new JwtException("malformed");
        Map<String, Object> header;
        byte[] sig;
        byte[] payloadBytes;
        try {
            header = Json.readObject(new String(Codec.unb64url(p[0]), java.nio.charset.StandardCharsets.UTF_8));
            payloadBytes = Codec.unb64url(p[1]);
            sig = Codec.unb64url(p[2]);
        } catch (IllegalArgumentException e) {
            throw new JwtException("malformed");
        }
        if (header.containsKey("crit")) throw new JwtException("crit_not_supported");
        Object algObj = header.get("alg");
        if (!(algObj instanceof String)) throw new JwtException("alg_missing");
        String alg = (String) algObj;
        if (alg.equalsIgnoreCase("none") || !o.algorithms.contains(alg)) throw new JwtException("alg_not_allowed");
        Object kidObj = header.get("kid");
        if (kidObj != null && !(kidObj instanceof String)) throw new JwtException("kid_invalid");
        Key key = keys.find((String) kidObj);
        if (key == null) throw new JwtException("key_not_found");
        requireKeyMatches(alg, key, false);
        byte[] signingInput = Codec.utf8(p[0] + "." + p[1]);
        if (sig.length == 0 || !signatureOk(alg, key, signingInput, sig)) throw new JwtException("bad_signature");

        Map<String, Object> claims;
        try {
            claims = Json.readObject(new String(payloadBytes, java.nio.charset.StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            throw new JwtException("malformed");
        }
        checkClaims(claims, o);
        return claims;
    }

    private static void checkClaims(Map<String, Object> c, Options o) {
        long now = o.clock.getAsLong();
        Double exp = num(c, "exp");
        if (exp == null && o.requireExp) throw new JwtException("exp_missing");
        if (exp != null && now >= exp + o.leewayS) throw new JwtException("expired");
        Double nbf = num(c, "nbf");
        if (nbf != null && now + o.leewayS < nbf) throw new JwtException("not_yet_valid");
        Double iat = num(c, "iat");
        if (o.maxAgeS > 0) {
            if (iat == null) throw new JwtException("iat_missing");
            if (now - iat > o.maxAgeS + o.leewayS) throw new JwtException("too_old");
        }
        if (iat != null && iat > now + o.leewayS) throw new JwtException("iat_in_future");
        if (o.issuer != null && !o.issuer.equals(c.get("iss"))) throw new JwtException("bad_issuer");
        if (!o.audience.isEmpty()) {
            Object aud = c.get("aud");
            boolean ok = false;
            if (aud instanceof String) ok = o.audience.contains(aud);
            else if (aud instanceof List) for (Object a : (List<?>) aud) ok |= a instanceof String && o.audience.contains(a);
            if (!ok) throw new JwtException("bad_audience");
        }
    }

    private static Double num(Map<String, Object> c, String k) {
        Object v = c.get(k);
        if (v == null) return null;
        if (!(v instanceof Number)) throw new JwtException("claim_type_" + k);
        return ((Number) v).doubleValue();
    }

    // ---- sign ----

    /** Signs with HS256 (SecretKey), RS256 (RSA private), ES256 (P-256 private) or EdDSA (Ed25519 private). */
    public static String sign(String alg, Map<String, Object> claims, Key key, String kid) {
        if (!SUPPORTED.contains(alg)) throw new IllegalArgumentException("unsupported alg");
        requireKeyMatches(alg, key, true);
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", alg);
        header.put("typ", "JWT");
        if (kid != null) header.put("kid", kid);
        String input = Codec.b64url(Codec.utf8(Json.write(header))) + "." + Codec.b64url(Codec.utf8(Json.write(claims)));
        byte[] sig;
        try {
            switch (alg) {
                case "HS256":
                    sig = Codec.hmac(key.getEncoded(), Codec.utf8(input));
                    break;
                case "RS256":
                    sig = jcaSign("SHA256withRSA", (PrivateKey) key, input);
                    break;
                case "ES256":
                    sig = derToRaw(jcaSign("SHA256withECDSA", (PrivateKey) key, input), 32);
                    break;
                default:
                    sig = jcaSign("Ed25519", (PrivateKey) key, input);
            }
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
        return input + "." + Codec.b64url(sig);
    }

    private static byte[] jcaSign(String name, PrivateKey k, String input) throws GeneralSecurityException {
        Signature s = Signature.getInstance(name);
        s.initSign(k);
        s.update(Codec.utf8(input));
        return s.sign();
    }

    // ---- key / signature plumbing ----

    private static void requireKeyMatches(String alg, Key key, boolean signing) {
        boolean ok;
        switch (alg) {
            case "HS256":
                ok = key instanceof SecretKey && !(key instanceof PublicKey) && key.getEncoded() != null
                        && key.getEncoded().length >= 32;
                break;
            case "RS256":
                ok = key instanceof RSAKey && ((RSAKey) key).getModulus().bitLength() >= 2048
                        && (signing ? key instanceof PrivateKey : key instanceof PublicKey);
                break;
            case "ES256":
                ok = key instanceof ECKey && ((ECKey) key).getParams().getOrder().bitLength() == 256
                        && (signing ? key instanceof PrivateKey : key instanceof PublicKey);
                break;
            default: // EdDSA
                ok = ("Ed25519".equals(key.getAlgorithm()) || "EdDSA".equals(key.getAlgorithm()))
                        && (signing ? key instanceof PrivateKey : key instanceof PublicKey);
        }
        if (!ok) {
            if (signing) throw new IllegalArgumentException("key does not match " + alg);
            throw new JwtException("key_mismatch");
        }
    }

    private static boolean signatureOk(String alg, Key key, byte[] input, byte[] sig) {
        try {
            switch (alg) {
                case "HS256":
                    return Codec.eq(Codec.hmac(key.getEncoded(), input), sig);
                case "RS256": {
                    Signature s = Signature.getInstance("SHA256withRSA");
                    s.initVerify((PublicKey) key);
                    s.update(input);
                    return s.verify(sig);
                }
                case "ES256": {
                    if (sig.length != 64) return false;
                    Signature s = Signature.getInstance("SHA256withECDSA");
                    s.initVerify((PublicKey) key);
                    s.update(input);
                    return s.verify(rawToDer(sig));
                }
                default: {
                    if (sig.length != 64) return false;
                    Signature s = Signature.getInstance("Ed25519");
                    s.initVerify((PublicKey) key);
                    s.update(input);
                    return s.verify(sig);
                }
            }
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /** JWS ES256 signatures are raw R||S; the JCA speaks DER. */
    static byte[] rawToDer(byte[] raw) {
        byte[] r = derInt(Arrays.copyOfRange(raw, 0, 32));
        byte[] s = derInt(Arrays.copyOfRange(raw, 32, 64));
        byte[] out = new byte[2 + r.length + s.length];
        out[0] = 0x30;
        out[1] = (byte) (r.length + s.length);
        System.arraycopy(r, 0, out, 2, r.length);
        System.arraycopy(s, 0, out, 2 + r.length, s.length);
        return out;
    }

    private static byte[] derInt(byte[] v) {
        int i = 0;
        while (i < v.length - 1 && v[i] == 0) i++;
        byte[] t = Arrays.copyOfRange(v, i, v.length);
        boolean pad = (t[0] & 0x80) != 0;
        byte[] out = new byte[2 + t.length + (pad ? 1 : 0)];
        out[0] = 0x02;
        out[1] = (byte) (t.length + (pad ? 1 : 0));
        System.arraycopy(t, 0, out, pad ? 3 : 2, t.length);
        return out;
    }

    static byte[] derToRaw(byte[] der, int size) {
        List<byte[]> ints = new ArrayList<>();
        int i = 2;
        if ((der[1] & 0x80) != 0) i = 2 + (der[1] & 0x7f);
        while (i < der.length) {
            int len = der[i + 1] & 0xff;
            ints.add(Arrays.copyOfRange(der, i + 2, i + 2 + len));
            i += 2 + len;
        }
        byte[] out = new byte[size * 2];
        for (int k = 0; k < 2; k++) {
            byte[] bi = new BigInteger(1, ints.get(k)).toByteArray();
            int from = Math.max(0, bi.length - size);
            System.arraycopy(bi, from, out, k * size + (size - (bi.length - from)), bi.length - from);
        }
        return out;
    }
}
