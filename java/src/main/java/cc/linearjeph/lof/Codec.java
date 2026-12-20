package cc.linearjeph.lof;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Small shared primitives (package-private): base64url, SHA-256, HMAC-SHA256, constant-time compare. */
final class Codec {
    private static final SecureRandom RNG = new SecureRandom();

    private Codec() {}

    static byte[] utf8(String s) { return s.getBytes(StandardCharsets.UTF_8); }

    static String b64url(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }

    /** Strict: only the url-safe alphabet, no padding, no whitespace. */
    static byte[] unb64url(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!ok) throw new IllegalArgumentException("bad base64url");
        }
        return Base64.getUrlDecoder().decode(s);
    }

    static byte[] random(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static String sha256Hex(byte[] in) { return Lof.hex(sha256(in)); }

    static byte[] hmac(byte[] key, byte[] msg) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            return m.doFinal(msg);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static boolean eq(byte[] a, byte[] b) { return MessageDigest.isEqual(a, b); }

    static boolean eq(String a, String b) { return MessageDigest.isEqual(utf8(a), utf8(b)); }

    static void requireSecret(byte[] secret, String what) {
        if (secret == null || secret.length < 32) throw new IllegalArgumentException(what + " must be at least 32 bytes");
    }
}
