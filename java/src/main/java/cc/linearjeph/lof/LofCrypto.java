package cc.linearjeph.lof;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * PIN hashing, webhook verification and AES-256-GCM sealing.
 *
 * <p>PIN hashing note: the contract format for other languages is scrypt. The JDK has no scrypt, and
 * this package has zero dependencies, so Java uses PBKDF2WithHmacSHA256 at 600000 iterations with the
 * format {@code pbkdf2-sha256$600000$salt_b64$hash_b64}. These hashes are verified by the Java SDK
 * only; they are NOT interchangeable with the scrypt hashes written by the other SDKs. Do not share a
 * PIN column between a Java service and a service using another LOF SDK.
 */
public final class LofCrypto {
    public static final int PBKDF2_ITERATIONS = 600_000;
    private static final int SALT_BYTES = 16;
    private static final int HASH_BYTES = 32;
    private static final int MAX_ITERATIONS = 5_000_000;
    private static final SecureRandom RNG = new SecureRandom();

    private LofCrypto() {}

    private static byte[] pbkdf2(String pin, byte[] salt, int iterations, int bytes) {
        char[] chars = pin.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(chars, salt, iterations, bytes * 8);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        } finally {
            spec.clearPassword();
            java.util.Arrays.fill(chars, '\0');
        }
    }

    public static String hashPin(String pin) {
        if (pin == null || pin.isEmpty()) throw new IllegalArgumentException("pin required");
        byte[] salt = new byte[SALT_BYTES];
        RNG.nextBytes(salt);
        byte[] h = pbkdf2(pin, salt, PBKDF2_ITERATIONS, HASH_BYTES);
        Base64.Encoder enc = Base64.getEncoder();
        return "pbkdf2-sha256$" + PBKDF2_ITERATIONS + "$" + enc.encodeToString(salt) + "$" + enc.encodeToString(h);
    }

    /** Constant-time verify. Returns false for any malformed or foreign (scrypt) hash. */
    public static boolean verifyPin(String pin, String stored) {
        if (pin == null || stored == null) return false;
        String[] p = stored.split("\\$", -1);
        if (p.length != 4 || !p[0].equals("pbkdf2-sha256")) return false;
        try {
            int iter = Integer.parseInt(p[1]);
            if (iter < 1 || iter > MAX_ITERATIONS) return false;
            byte[] salt = Base64.getDecoder().decode(p[2]);
            byte[] want = Base64.getDecoder().decode(p[3]);
            if (want.length == 0 || salt.length == 0) return false;
            byte[] got = pbkdf2(pin, salt, iter, want.length);
            return MessageDigest.isEqual(got, want);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** Header {@code t=<unix>,v1=<hex hmac-sha256(secret, "<t>.<body>")>}. */
    public static boolean verifyWebhook(String secret, String body, String header, long nowUnix, long toleranceS) {
        if (secret == null || body == null || header == null) return false;
        long t = Long.MIN_VALUE;
        java.util.List<String> sigs = new java.util.ArrayList<>();
        for (String part : header.split(",")) {
            int eq = part.indexOf('=');
            if (eq < 0) continue;
            String k = part.substring(0, eq).trim();
            String v = part.substring(eq + 1).trim();
            if (k.equals("t")) {
                try { t = Long.parseLong(v); } catch (NumberFormatException e) { return false; }
            } else if (k.equals("v1")) {
                sigs.add(v);
            }
        }
        if (t == Long.MIN_VALUE || sigs.isEmpty()) return false;
        if (Math.abs(nowUnix - t) > toleranceS) return false;
        byte[] want = hmac(secret.getBytes(StandardCharsets.UTF_8), (t + "." + body).getBytes(StandardCharsets.UTF_8));
        boolean ok = false;
        for (String s : sigs) {
            byte[] got = unhex(s);
            if (got != null && MessageDigest.isEqual(got, want)) ok = true;
        }
        return ok;
    }

    public static boolean verifyWebhook(String secret, String body, String header, long nowUnix) {
        return verifyWebhook(secret, body, header, nowUnix, 300);
    }

    /** Builds a valid header, for tests and for services that send LOF-style webhooks. */
    public static String signWebhook(String secret, String body, long unix) {
        byte[] mac = hmac(secret.getBytes(StandardCharsets.UTF_8), (unix + "." + body).getBytes(StandardCharsets.UTF_8));
        return "t=" + unix + ",v1=" + Lof.hex(mac);
    }

    private static byte[] hmac(byte[] key, byte[] msg) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            return m.doFinal(msg);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] unhex(String s) {
        if (s.length() % 2 != 0) return null;
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(s.charAt(i * 2), 16);
            int lo = Character.digit(s.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    /** AES-256-GCM. Output {@code lofe1.<nonce_b64>.<ct_b64>} (ct includes the 16-byte tag). */
    public static String seal(byte[] key32, byte[] plaintext, byte[] aad) {
        requireKey(key32);
        byte[] nonce = new byte[12];
        RNG.nextBytes(nonce);
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(128, nonce));
            if (aad != null && aad.length > 0) c.updateAAD(aad);
            byte[] ct = c.doFinal(plaintext);
            Base64.Encoder enc = Base64.getEncoder();
            return "lofe1." + enc.encodeToString(nonce) + "." + enc.encodeToString(ct);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Throws {@link LofException} (code "decrypt_failed") on a wrong key, wrong aad or tampering. */
    public static byte[] open(byte[] key32, String sealed, byte[] aad) {
        requireKey(key32);
        String[] p = sealed == null ? new String[0] : sealed.split("\\.", -1);
        if (p.length != 3 || !p[0].equals("lofe1")) throw new LofException(0, "decrypt_failed", "malformed sealed value");
        try {
            byte[] nonce = Base64.getDecoder().decode(p[1]);
            byte[] ct = Base64.getDecoder().decode(p[2]);
            if (nonce.length != 12) throw new LofException(0, "decrypt_failed", "malformed sealed value");
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(128, nonce));
            if (aad != null && aad.length > 0) c.updateAAD(aad);
            return c.doFinal(ct);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new LofException(0, "decrypt_failed", "could not open sealed value");
        }
    }

    private static void requireKey(byte[] key) {
        if (key == null || key.length != 32) throw new IllegalArgumentException("key must be 32 bytes");
    }
}
