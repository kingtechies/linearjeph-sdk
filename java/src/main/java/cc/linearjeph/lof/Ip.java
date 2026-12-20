package cc.linearjeph.lof;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;

/** IP literal parsing (never touches DNS), CIDR matching and the non-public-address test used by the SSRF guard. */
public final class Ip {
    private Ip() {}

    /** Parses an IPv4 or IPv6 literal; returns null if the text is not a literal (so no DNS lookup can happen). */
    public static InetAddress parse(String text) {
        if (text == null) return null;
        String t = text.trim();
        if (t.startsWith("[") && t.endsWith("]")) t = t.substring(1, t.length() - 1);
        int pct = t.indexOf('%');
        if (pct >= 0) t = t.substring(0, pct);
        if (t.isEmpty()) return null;
        if (t.indexOf(':') >= 0) {
            for (int i = 0; i < t.length(); i++) {
                char c = t.charAt(i);
                if (!(Character.digit(c, 16) >= 0 || c == ':' || c == '.')) return null;
            }
        } else {
            String[] p = t.split("\\.", -1);
            if (p.length != 4) return null;
            for (String s : p) {
                if (s.isEmpty() || s.length() > 3) return null;
                for (int i = 0; i < s.length(); i++) if (s.charAt(i) < '0' || s.charAt(i) > '9') return null;
                if (Integer.parseInt(s) > 255) return null;
            }
        }
        try {
            return InetAddress.getByName(t);
        } catch (UnknownHostException e) {
            return null;
        }
    }

    /** CIDR or bare address ("10.0.0.0/8", "2001:db8::/32", "1.2.3.4"). Returns false for invalid input. */
    public static boolean inCidr(InetAddress addr, String cidr) {
        if (addr == null || cidr == null) return false;
        String c = cidr.trim();
        int slash = c.indexOf('/');
        InetAddress net = parse(slash < 0 ? c : c.substring(0, slash));
        if (net == null) return false;
        byte[] a = addr.getAddress();
        byte[] n = net.getAddress();
        if (a.length != n.length) return false;
        int bits = a.length * 8;
        if (slash >= 0) {
            try {
                bits = Integer.parseInt(c.substring(slash + 1).trim());
            } catch (NumberFormatException e) {
                return false;
            }
            if (bits < 0 || bits > a.length * 8) return false;
        }
        return prefixEquals(a, n, bits);
    }

    private static boolean prefixEquals(byte[] a, byte[] b, int bits) {
        int full = bits / 8;
        if (!Arrays.equals(Arrays.copyOf(a, full), Arrays.copyOf(b, full))) return false;
        int rem = bits % 8;
        if (rem == 0) return true;
        int mask = (0xff << (8 - rem)) & 0xff;
        return (a[full] & mask) == (b[full] & mask);
    }

    /**
     * True when the address must never be reached from server-side fetches: loopback, any-local, link-local
     * (includes 169.254.169.254 metadata), site-local, multicast, RFC 1918, CGNAT 100.64/10, 0/8, 192.0.0/24,
     * 198.18/15, 240/4, IPv6 unique-local fc00::/7, and IPv6 forms that embed a private IPv4
     * (NAT64 64:ff9b::/96, 6to4 2002::/16, IPv4-compatible ::a.b.c.d).
     */
    public static boolean isNonPublic(InetAddress a) {
        if (a.isAnyLocalAddress() || a.isLoopbackAddress() || a.isLinkLocalAddress() || a.isSiteLocalAddress()
                || a.isMulticastAddress()) {
            return true;
        }
        byte[] b = a.getAddress();
        if (b.length == 4) return nonPublicV4(b);
        int b0 = b[0] & 0xff;
        if ((b0 & 0xfe) == 0xfc) return true; // fc00::/7
        boolean zero80 = true;
        for (int i = 0; i < 10; i++) zero80 &= b[i] == 0;
        if (zero80 && (b[10] == 0 && b[11] == 0 || (b[10] & 0xff) == 0xff && (b[11] & 0xff) == 0xff)) {
            return nonPublicV4(Arrays.copyOfRange(b, 12, 16)); // ::a.b.c.d and ::ffff:a.b.c.d
        }
        if (b0 == 0x00 && b[1] == 0x64 && (b[2] & 0xff) == 0xff && b[3] == (byte) 0x9b) {
            return nonPublicV4(Arrays.copyOfRange(b, 12, 16)); // 64:ff9b::/96
        }
        if (b0 == 0x20 && b[1] == 0x02) return nonPublicV4(Arrays.copyOfRange(b, 2, 6)); // 6to4
        if (b0 == 0x20 && b[1] == 0x01 && b[2] == 0x0d && (b[3] & 0xff) == 0xb8) return true; // documentation
        return false;
    }

    private static boolean nonPublicV4(byte[] b) {
        int o0 = b[0] & 0xff;
        int o1 = b[1] & 0xff;
        int o2 = b[2] & 0xff;
        if (o0 == 0 || o0 == 10 || o0 == 127 || o0 >= 224) return true;
        if (o0 == 100 && (o1 & 0xc0) == 64) return true;
        if (o0 == 169 && o1 == 254) return true;
        if (o0 == 172 && (o1 & 0xf0) == 16) return true;
        if (o0 == 192 && o1 == 168) return true;
        if (o0 == 192 && o1 == 0 && o2 == 0) return true;
        if (o0 == 192 && o1 == 0 && o2 == 2) return true;
        if (o0 == 198 && (o1 == 18 || o1 == 19)) return true;
        if (o0 == 198 && o1 == 51 && o2 == 100) return true;
        return o0 == 203 && o1 == 0 && o2 == 113;
    }
}
