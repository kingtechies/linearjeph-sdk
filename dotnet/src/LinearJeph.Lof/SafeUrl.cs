using System.Net;
using System.Net.Sockets;

namespace LinearJeph.Lof;

public sealed class UnsafeUrlException : Exception
{
    public UnsafeUrlException(string message) : base(message) { }
}

public sealed record SafeTarget(Uri Uri, IReadOnlyList<IPAddress> Addresses);

/// <summary>SSRF guard: scheme allowlist, DNS resolution, private/loopback/link-local/metadata addresses refused.</summary>
public static class SafeOutbound
{
    /// <summary>
    /// Returns the URL with its vetted addresses. Connect to one of <see cref="SafeTarget.Addresses"/> directly
    /// (with the original Host header) so a later DNS answer cannot swap in a private address (rebinding).
    /// </summary>
    public static SafeTarget Check(string url, Func<string, IPAddress[]>? resolver = null, bool allowHttp = false)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) throw new UnsafeUrlException("not an absolute URL");
        if (u.Scheme != "https" && !(allowHttp && u.Scheme == "http")) throw new UnsafeUrlException("scheme not allowed");
        if (!string.IsNullOrEmpty(u.UserInfo)) throw new UnsafeUrlException("credentials in URL");
        var host = u.IdnHost;
        if (string.IsNullOrEmpty(host)) throw new UnsafeUrlException("no host");
        IPAddress[] addrs;
        if (IPAddress.TryParse(host.Trim('[', ']'), out var literal)) addrs = new[] { literal };
        else
        {
            if (host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) || host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
                throw new UnsafeUrlException("localhost refused");
            try { addrs = (resolver ?? Dns.GetHostAddresses)(host); }
            catch (SocketException) { throw new UnsafeUrlException("host did not resolve"); }
        }
        if (addrs.Length == 0) throw new UnsafeUrlException("host did not resolve");
        foreach (var a in addrs) if (IsBlocked(a)) throw new UnsafeUrlException("address is not publicly routable");
        return new SafeTarget(u, addrs);
    }

    public static bool IsBlocked(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip)) return true;
        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            if (b[0] == 0 || b[0] == 10 || b[0] == 127) return true;
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;       // CGNAT
            if (b[0] == 169 && b[1] == 254) return true;                      // link-local + cloud metadata
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
            if (b[0] == 192 && b[1] == 168) return true;
            if (b[0] == 192 && b[1] == 0 && b[2] == 0) return true;
            if (b[0] == 198 && (b[1] == 18 || b[1] == 19)) return true;
            if (b[0] >= 224) return true;                                      // multicast + reserved + broadcast
            return false;
        }
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.IsIPv6UniqueLocal) return true;
            if (ip.Equals(IPAddress.IPv6Any)) return true;
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8) return true; // documentation
            if (b[0] == 0xfd && b[1] == 0x00 && b[2] == 0x0e && b[3] == 0xc2) return true; // AWS IPv6 metadata
            return false;
        }
        return true;
    }
}

/// <summary>Open-redirect guard.</summary>
public static class SafeRedirect
{
    /// <summary>
    /// Returns the target when it is a same-site path or an http(s) URL to an allowed host; otherwise the fallback.
    /// </summary>
    public static string Check(string? target, IEnumerable<string> allowedHosts, string fallback = "/")
    {
        if (string.IsNullOrEmpty(target) || target.Length > 2048) return fallback;
        foreach (var c in target) if (c < 0x20 || c == 0x7f || c == '\\') return fallback;
        if (target[0] == '/')
        {
            if (target.Length > 1 && (target[1] == '/' || target[1] == '\\')) return fallback;
            return target;
        }
        if (!Uri.TryCreate(target, UriKind.Absolute, out var u)) return fallback;
        if (u.Scheme != "https" && u.Scheme != "http") return fallback;
        if (!string.IsNullOrEmpty(u.UserInfo)) return fallback;
        var host = u.IdnHost.ToLowerInvariant();
        return allowedHosts.Any(h => string.Equals(h, host, StringComparison.OrdinalIgnoreCase)) ? target : fallback;
    }
}
