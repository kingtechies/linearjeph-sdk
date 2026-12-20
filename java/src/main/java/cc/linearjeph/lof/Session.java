package cc.linearjeph.lof;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Signed, expiring session tokens (CONTRACT-v2): {@code lofs1.<b64url(canonical {exp,iat,v})>.<b64url(hmac)>} with
 * {@code hmac = HMAC-SHA256(secret, "lofs1." + payloadSegment)}. The value is NOT encrypted (do not put secrets in
 * it); it is tamper-proof and expires ({@code now < exp}). Secrets must be 32+ bytes. Pass several secrets to
 * {@link #verify(String, List, long)} to rotate without logging everyone out.
 */
public final class Session {
    private static final String PREFIX = "lofs1";
    private static final int MAX_LEN = 4096;

    private Session() {}

    /** A verified token's claims. */
    public record Claims(String value, long iat, long exp) {}

    public static String sign(String value, byte[] secret, long ttlSeconds) {
        return sign(value, secret, ttlSeconds, System.currentTimeMillis() / 1000);
    }

    public static String sign(String value, byte[] secret, long ttlSeconds, long nowSeconds) {
        Codec.requireSecret(secret, "session secret");
        if (value == null) throw new IllegalArgumentException("value required");
        if (ttlSeconds <= 0) throw new IllegalArgumentException("ttl must be positive");
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("v", value);
        payload.put("iat", nowSeconds);
        payload.put("exp", nowSeconds + ttlSeconds);
        String seg = Codec.b64url(Canonical.bytes(payload));
        return PREFIX + "." + seg + "." + Codec.b64url(Codec.hmac(secret, Codec.utf8(PREFIX + "." + seg)));
    }

    public static Optional<String> verify(String token, byte[] secret, long nowSeconds) {
        return verify(token, List.of(secret), nowSeconds);
    }

    public static Optional<String> verify(String token, List<byte[]> secrets, long nowSeconds) {
        return verifyClaims(token, secrets, nowSeconds).map(Claims::value);
    }

    public static Optional<Claims> verifyClaims(String token, byte[] secret, long nowSeconds) {
        return verifyClaims(token, List.of(secret), nowSeconds);
    }

    /** Empty on tamper, expiry, bad format or oversize. The first secret signs; any listed secret verifies. */
    public static Optional<Claims> verifyClaims(String token, List<byte[]> secrets, long nowSeconds) {
        if (token == null || token.length() > MAX_LEN) return Optional.empty();
        String[] p = token.split("\\.", -1);
        if (p.length != 3 || !p[0].equals(PREFIX)) return Optional.empty();
        byte[] mac;
        byte[] payload;
        try {
            mac = Codec.unb64url(p[2]);
            payload = Codec.unb64url(p[1]);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
        byte[] msg = Codec.utf8(p[0] + "." + p[1]);
        boolean ok = false;
        for (byte[] s : secrets) {
            Codec.requireSecret(s, "session secret");
            ok |= Codec.eq(Codec.hmac(s, msg), mac);
        }
        if (!ok) return Optional.empty();
        try {
            Map<String, Object> m = Json.readObject(new String(payload, StandardCharsets.UTF_8));
            if (!(m.get("v") instanceof String) || !(m.get("exp") instanceof Number) || !(m.get("iat") instanceof Number)) {
                return Optional.empty();
            }
            long exp = ((Number) m.get("exp")).longValue();
            if (nowSeconds >= exp) return Optional.empty();
            return Optional.of(new Claims((String) m.get("v"), ((Number) m.get("iat")).longValue(), exp));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }
}
