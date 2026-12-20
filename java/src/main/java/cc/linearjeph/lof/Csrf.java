package cc.linearjeph.lof;

/**
 * HMAC-bound double-submit CSRF tokens: {@code <nonce>.<b64url(hmac(secret, "lofcsrf1|" + sessionId + "|" + nonce))>}
 * where the nonce is 18 random bytes as base64url (24 characters).
 * The token is bound to the session, so one planted in a victim's cookie by a sibling domain fails verification.
 */
public final class Csrf {
    private Csrf() {}

    public static String issue(String sessionId, byte[] secret) {
        return issue(sessionId, secret, Codec.b64url(Codec.random(18)));
    }

    /** Deterministic form for test vectors; production code uses {@link #issue(String, byte[])}. */
    static String issue(String sessionId, byte[] secret, String nonce) {
        Codec.requireSecret(secret, "csrf secret");
        if (sessionId == null || sessionId.isEmpty()) throw new IllegalArgumentException("session id required");
        return nonce + "." + Codec.b64url(Codec.hmac(secret, Codec.utf8("lofcsrf1|" + sessionId + "|" + nonce)));
    }

    public static boolean verify(String token, String sessionId, byte[] secret) {
        Codec.requireSecret(secret, "csrf secret");
        if (token == null || sessionId == null || sessionId.isEmpty() || token.length() > 256) return false;
        String[] p = token.split("\\.", -1);
        if (p.length != 2) return false;
        try {
            byte[] mac = Codec.unb64url(p[1]);
            return Codec.eq(Codec.hmac(secret, Codec.utf8("lofcsrf1|" + sessionId + "|" + p[0])), mac);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** Double-submit check: the cookie value and the header/form value must be identical and valid for the session. */
    public static boolean verifyDoubleSubmit(String cookieToken, String headerToken, String sessionId, byte[] secret) {
        if (cookieToken == null || headerToken == null) return false;
        return Codec.eq(cookieToken, headerToken) && verify(headerToken, sessionId, secret);
    }

    /** Safe methods never need a token. */
    public static boolean isUnsafeMethod(String method) {
        if (method == null) return true;
        switch (method.toUpperCase(java.util.Locale.ROOT)) {
            case "GET": case "HEAD": case "OPTIONS": case "TRACE": return false;
            default: return true;
        }
    }
}
