package cc.linearjeph.lof;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** LOF identifier tokens (lofh1_), normalisation and masking. See docs/lof/CONTRACT.md section 2. */
public final class Lof {
    public static final String TOKEN_PREFIX = "lofh1_";

    private Lof() {}

    private static IllegalArgumentException bad(String kind) {
        return new IllegalArgumentException("invalid " + kind);
    }

    private static boolean isDigit(char c) { return c >= '0' && c <= '9'; }

    private static String digitsOnly(String s) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length(); i++) if (isDigit(s.charAt(i))) b.append(s.charAt(i));
        return b.toString();
    }

    private static boolean allDigits(String s) {
        if (s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) if (!isDigit(s.charAt(i))) return false;
        return true;
    }

    /** Returns the canonical form for the kind, or throws IllegalArgumentException. */
    public static String normalize(String kind, String value) {
        if (kind == null || value == null) throw new IllegalArgumentException("kind and value required");
        switch (kind) {
            case "bvn":
            case "nin": {
                String d = digitsOnly(value);
                if (d.length() != 11) throw bad(kind);
                return d;
            }
            case "phone": {
                String d = digitsOnly(value);
                if (d.length() == 11 && d.charAt(0) == '0') d = "234" + d.substring(1);
                else if (d.length() == 10 && "789".indexOf(d.charAt(0)) >= 0) d = "234" + d;
                if (d.length() != 13 || !d.startsWith("234")) throw bad(kind);
                return d;
            }
            case "email":
                return normalizeEmail(value);
            case "account":
                return normalizeAccount(value);
            case "device": {
                String t = value.trim();
                if (t.isEmpty() || t.length() > 256) throw bad(kind);
                return t;
            }
            case "ip":
                return normalizeIp(value);
            default:
                throw new IllegalArgumentException("unknown kind: " + kind);
        }
    }

    private static String normalizeEmail(String value) {
        String s = value.trim().toLowerCase(Locale.ROOT);
        int at = s.indexOf('@');
        if (at < 0 || at != s.lastIndexOf('@')) throw bad("email");
        String local = s.substring(0, at);
        String domain = s.substring(at + 1);
        int plus = local.indexOf('+');
        if (plus >= 0) local = local.substring(0, plus);
        if (domain.equals("googlemail.com")) domain = "gmail.com";
        if (domain.equals("gmail.com")) local = local.replace(".", "");
        if (local.isEmpty() || domain.indexOf('.') < 0 || domain.startsWith(".") || domain.endsWith(".")) {
            throw bad("email");
        }
        return local + "@" + domain;
    }

    private static String normalizeAccount(String value) {
        String s = value.trim();
        int sep = -1;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == ':' || c == '/' || c == '-') {
                if (sep >= 0) throw bad("account");
                sep = i;
            }
        }
        if (sep < 0) throw bad("account");
        String bank = s.substring(0, sep);
        String acct = s.substring(sep + 1);
        if (!(bank.length() == 3 || bank.length() == 6) || !allDigits(bank)) throw bad("account");
        if (acct.length() != 10 || !allDigits(acct)) throw bad("account");
        if (bank.length() == 3) bank = "000" + bank;
        return bank + ":" + acct;
    }

    // ---- IP canonicalisation (IPv4 dotted quad, IPv6 compressed per RFC 5952) ----

    private static int[] parseV4(String s) {
        String[] p = s.split("\\.", -1);
        if (p.length != 4) return null;
        int[] o = new int[4];
        for (int i = 0; i < 4; i++) {
            String t = p[i];
            if (t.isEmpty() || t.length() > 3 || !allDigits(t)) return null;
            if (t.length() > 1 && t.charAt(0) == '0') return null;
            int v = Integer.parseInt(t);
            if (v > 255) return null;
            o[i] = v;
        }
        return o;
    }

    private static List<Integer> groups(String part, boolean allowV4Last) {
        List<Integer> out = new ArrayList<>();
        if (part.isEmpty()) return out;
        String[] toks = part.split(":", -1);
        for (int i = 0; i < toks.length; i++) {
            String t = toks[i];
            if (allowV4Last && i == toks.length - 1 && t.indexOf('.') >= 0) {
                int[] v4 = parseV4(t);
                if (v4 == null) return null;
                out.add((v4[0] << 8) | v4[1]);
                out.add((v4[2] << 8) | v4[3]);
                continue;
            }
            if (t.isEmpty() || t.length() > 4) return null;
            int v = 0;
            for (int k = 0; k < t.length(); k++) {
                int d = Character.digit(t.charAt(k), 16);
                if (d < 0 || t.charAt(k) > 'f') return null;
                v = v * 16 + d;
            }
            out.add(v);
        }
        return out;
    }

    private static String normalizeIp(String value) {
        String s = value.trim();
        if (s.indexOf(':') < 0) {
            int[] o = parseV4(s);
            if (o == null) throw bad("ip");
            return o[0] + "." + o[1] + "." + o[2] + "." + o[3];
        }
        int dc = s.indexOf("::");
        if (dc != s.lastIndexOf("::")) throw bad("ip");
        int[] g = new int[8];
        if (dc < 0) {
            List<Integer> all = groups(s, true);
            if (all == null || all.size() != 8) throw bad("ip");
            for (int i = 0; i < 8; i++) g[i] = all.get(i);
        } else {
            List<Integer> head = groups(s.substring(0, dc), false);
            List<Integer> tail = groups(s.substring(dc + 2), true);
            if (head == null || tail == null || head.size() + tail.size() > 7) throw bad("ip");
            for (int i = 0; i < head.size(); i++) g[i] = head.get(i);
            for (int i = 0; i < tail.size(); i++) g[8 - tail.size() + i] = tail.get(i);
        }
        int bestStart = -1, bestLen = 0;
        for (int i = 0; i < 8; ) {
            if (g[i] != 0) { i++; continue; }
            int j = i;
            while (j < 8 && g[j] == 0) j++;
            if (j - i > bestLen) { bestLen = j - i; bestStart = i; }
            i = j;
        }
        if (bestLen < 2) bestStart = -1;
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i == bestStart) {
                b.append("::");
                i += bestLen - 1;
                continue;
            }
            if (b.length() > 0 && b.charAt(b.length() - 1) != ':') b.append(':');
            b.append(Integer.toHexString(g[i]));
        }
        return b.toString();
    }

    // ---- tokens and masks ----

    /** "lofh1_" + hex(SHA256("lof:v1:" + kind + ":" + normalized)). */
    public static String tokenize(String kind, String value) {
        String n = normalize(kind, value);
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] h = md.digest(("lof:v1:" + kind + ":" + n).getBytes(StandardCharsets.UTF_8));
            return TOKEN_PREFIX + hex(h);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static String hex(byte[] b) {
        char[] d = "0123456789abcdef".toCharArray();
        char[] out = new char[b.length * 2];
        for (int i = 0; i < b.length; i++) {
            out[i * 2] = d[(b[i] >> 4) & 0xf];
            out[i * 2 + 1] = d[b[i] & 0xf];
        }
        return new String(out);
    }

    /** Display mask: bvn/nin 222*****678, phone +234803****567, email a***@example.ng, account 012****789. */
    public static String mask(String kind, String value) {
        String n = normalize(kind, value);
        switch (kind) {
            case "bvn":
            case "nin":
                return n.substring(0, 3) + "*****" + n.substring(8);
            case "phone":
                return "+" + n.substring(0, 6) + "****" + n.substring(10);
            case "email": {
                int at = n.indexOf('@');
                return n.charAt(0) + "***" + n.substring(at);
            }
            case "account": {
                String acct = n.substring(n.indexOf(':') + 1);
                return acct.substring(0, 3) + "****" + acct.substring(7);
            }
            default:
                throw new IllegalArgumentException("mask is not defined for kind: " + kind);
        }
    }
}
