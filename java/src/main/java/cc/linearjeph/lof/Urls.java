package cc.linearjeph.lof;

import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.Collection;
import java.util.Locale;
import java.util.Set;

/** SSRF and open-redirect guards. */
public final class Urls {
    private Urls() {}

    /** Resolves a host name to all of its addresses. Inject a fake in tests; the default uses the system resolver. */
    @FunctionalInterface
    public interface Resolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    /** Thrown when an outbound URL is refused; the message never echoes the URL. */
    public static final class UnsafeUrlException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public UnsafeUrlException(String reason) { super("unsafe url: " + reason); }
    }

    /** A vetted target. Connect to {@link #address}, not to the host name, so DNS cannot change between check and use. */
    public static final class SafeTarget {
        public final URI uri;
        public final InetAddress address;
        public final int port;

        SafeTarget(URI uri, InetAddress address, int port) {
            this.uri = uri;
            this.address = address;
            this.port = port;
        }
    }

    /** https only, system DNS. */
    public static SafeTarget safeOutbound(String url) { return safeOutbound(url, Set.of("https"), InetAddress::getAllByName); }

    public static SafeTarget safeOutbound(String url, Set<String> schemes, Resolver resolver) {
        if (url == null || url.isEmpty() || url.length() > 2048) throw new UnsafeUrlException("empty or oversized");
        for (int i = 0; i < url.length(); i++) {
            char c = url.charAt(i);
            if (c <= 0x20 || c == 0x7f || c == '\\') throw new UnsafeUrlException("forbidden character");
        }
        URI u;
        try {
            u = new URI(url);
        } catch (URISyntaxException e) {
            throw new UnsafeUrlException("malformed");
        }
        String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
        if (!schemes.contains(scheme)) throw new UnsafeUrlException("scheme not allowed");
        if (u.getRawUserInfo() != null) throw new UnsafeUrlException("credentials in url");
        String host = u.getHost();
        if (host == null || host.isEmpty()) throw new UnsafeUrlException("no host");
        String h = host.toLowerCase(Locale.ROOT);
        if (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        if (h.equals("localhost") || h.endsWith(".localhost") || h.endsWith(".internal") || h.endsWith(".local")) {
            throw new UnsafeUrlException("internal host name");
        }
        int port = u.getPort() >= 0 ? u.getPort() : (scheme.equals("https") ? 443 : 80);
        InetAddress[] addrs;
        InetAddress literal = Ip.parse(h);
        if (literal != null) {
            addrs = new InetAddress[] {literal};
        } else {
            if (looksNumeric(h)) throw new UnsafeUrlException("non-standard ip notation");
            try {
                addrs = resolver.resolve(h);
            } catch (UnknownHostException e) {
                throw new UnsafeUrlException("host did not resolve");
            }
        }
        if (addrs == null || addrs.length == 0) throw new UnsafeUrlException("host did not resolve");
        for (InetAddress a : addrs) {
            if (Ip.isNonPublic(a)) throw new UnsafeUrlException("address not public");
        }
        return new SafeTarget(u, addrs[0], port);
    }

    /** Blocks forms like 2130706433, 0x7f.1 and 017700000001 that some resolvers read as IPv4. */
    private static boolean looksNumeric(String h) {
        boolean any = false;
        for (int i = 0; i < h.length(); i++) {
            char c = h.charAt(i);
            if (!(Character.digit(c, 16) >= 0 || c == '.' || c == 'x')) return false;
            any = true;
        }
        if (!any) return false;
        String last = h.substring(h.lastIndexOf('.') + 1);
        return !last.isEmpty() && (last.chars().allMatch(Character::isDigit) || last.startsWith("0x"));
    }

    /**
     * Returns {@code target} when it is a same-site path ({@code /x}, not {@code //x} or {@code /\x}) or an
     * https URL whose host is in {@code allowedHosts} (exact, or {@code *.example.ng} for subdomains);
     * otherwise returns {@code fallback}.
     */
    public static String safeRedirect(String target, Collection<String> allowedHosts, String fallback) {
        return isSafeRedirect(target, allowedHosts) ? target : fallback;
    }

    public static boolean isSafeRedirect(String target, Collection<String> allowedHosts) {
        if (target == null || target.isEmpty() || target.length() > 2048) return false;
        for (int i = 0; i < target.length(); i++) {
            char c = target.charAt(i);
            if (c <= 0x20 || c == 0x7f || c == '\\') return false;
        }
        if (target.startsWith("/")) return !target.startsWith("//");
        URI u;
        try {
            u = new URI(target);
        } catch (URISyntaxException e) {
            return false;
        }
        if (!"https".equalsIgnoreCase(u.getScheme()) || u.getRawUserInfo() != null || u.getHost() == null) return false;
        String host = u.getHost().toLowerCase(Locale.ROOT);
        for (String allowed : allowedHosts) {
            String a = allowed.toLowerCase(Locale.ROOT);
            if (a.startsWith("*.")) {
                if (host.endsWith(a.substring(1)) && host.length() > a.length() - 1) return true;
            } else if (host.equals(a)) {
                return true;
            }
        }
        return false;
    }
}
