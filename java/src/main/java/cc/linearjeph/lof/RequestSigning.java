package cc.linearjeph.lof;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Service-to-service request signing (CONTRACT-v2). Header {@code LOF-Signature: t=<unix>,v1=<hex>} where
 * {@code v1 = hex(hmac-sha256(secret, "lofreq1\n" + METHOD + "\n" + pathWithQuery + "\n" + t + "\n" + sha256hex(body)))}.
 * Pair with {@link Nonce} when replays inside the tolerance window matter.
 */
public final class RequestSigning {
    public static final String SIGNATURE_HEADER = "LOF-Signature";

    private RequestSigning() {}

    private static String canonical(long ts, String method, String path, byte[] body) {
        return "lofreq1\n" + method.toUpperCase(Locale.ROOT) + "\n" + path + "\n" + ts + "\n"
                + Codec.sha256Hex(body == null ? new byte[0] : body);
    }

    /** The header value {@code t=<unix>,v1=<hex>}. */
    public static String sign(byte[] secret, String method, String path, byte[] body, long timestamp) {
        Codec.requireSecret(secret, "signing secret");
        return "t=" + timestamp + ",v1=" + Lof.hex(Codec.hmac(secret, Codec.utf8(canonical(timestamp, method, path, body))));
    }

    /** Headers to attach to the outgoing request. */
    public static Map<String, String> headers(byte[] secret, String method, String path, byte[] body, long timestamp) {
        Map<String, String> h = new LinkedHashMap<>();
        h.put(SIGNATURE_HEADER, sign(secret, method, path, body, timestamp));
        return h;
    }

    /** Valid when the MAC matches and {@code |now - t| <= toleranceSeconds} (the contract default is 300). */
    public static boolean verify(byte[] secret, String method, String path, byte[] body, String header, long now,
                                 long toleranceSeconds) {
        Codec.requireSecret(secret, "signing secret");
        if (header == null) return false;
        String t = null;
        String v1 = null;
        for (String part : header.split(",")) {
            int eq = part.indexOf('=');
            if (eq < 0) continue;
            String k = part.substring(0, eq).trim();
            if (k.equals("t")) t = part.substring(eq + 1).trim();
            else if (k.equals("v1")) v1 = part.substring(eq + 1).trim();
        }
        if (t == null || v1 == null) return false;
        long ts;
        try {
            ts = Long.parseLong(t);
        } catch (NumberFormatException e) {
            return false;
        }
        if (Math.abs(now - ts) > toleranceSeconds) return false;
        String want = Lof.hex(Codec.hmac(secret, Codec.utf8(canonical(ts, method, path, body))));
        return Codec.eq(want, v1.toLowerCase(Locale.ROOT));
    }
}
