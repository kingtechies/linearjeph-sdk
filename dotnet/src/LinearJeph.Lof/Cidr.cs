using System.Net;
using System.Net.Sockets;

namespace LinearJeph.Lof;

/// <summary>CIDR and glob matching used by the bundle evaluator.</summary>
public static class Cidr
{
    /// <summary>True when ip equals the entry (a plain address) or falls inside it (a CIDR). Malformed entries never match.</summary>
    public static bool Matches(string entry, IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        var slash = entry.IndexOf('/');
        var addrText = slash < 0 ? entry : entry[..slash];
        if (!IPAddress.TryParse(addrText, out var net)) return false;
        if (net.IsIPv4MappedToIPv6) net = net.MapToIPv4();
        if (net.AddressFamily != ip.AddressFamily) return false;
        var nb = net.GetAddressBytes();
        var ib = ip.GetAddressBytes();
        var bits = nb.Length * 8;
        if (slash >= 0)
        {
            if (!int.TryParse(entry[(slash + 1)..], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out bits)) return false;
            if (bits < 0 || bits > nb.Length * 8) return false;
        }
        var full = bits / 8;
        for (var i = 0; i < full; i++) if (nb[i] != ib[i]) return false;
        var rest = bits % 8;
        if (rest == 0) return true;
        var mask = (byte)(0xFF << (8 - rest));
        return (nb[full] & mask) == (ib[full] & mask);
    }

    public static bool MatchesAny(IEnumerable<string>? entries, IPAddress ip) => entries is not null && entries.Any(e => Matches(e, ip));

    /// <summary>
    /// Route glob (CONTRACT-v2 section O): "*" is one path segment (and a wildcard inside a segment), a final "**" is the rest of the
    /// path, including nothing at all. Query/fragment are dropped, the request path is percent-decoded, backslashes become slashes,
    /// empty and "." segments are ignored, ".." is resolved, and matching is case-insensitive.
    /// </summary>
    public static bool GlobMatch(string pattern, string path)
    {
        var pp = Segments(pattern, false);
        var sp = Segments(path, true);
        for (var i = 0; i < pp.Count; i++)
        {
            if (pp[i] == "**") return i == pp.Count - 1;
            if (i >= sp.Count) return false;
            if (!SegmentMatch(pp[i], sp[i])) return false;
        }
        return pp.Count == sp.Count;
    }

    private static List<string> Segments(string? p, bool request)
    {
        p ??= "";
        var q = p.IndexOfAny(new[] { '?', '#' });
        if (q >= 0) p = p[..q];
        if (request)
        {
            try { p = Uri.UnescapeDataString(p); } catch (UriFormatException) { }
        }
        p = p.Replace('\\', '/').ToLowerInvariant();
        var outp = new List<string>();
        foreach (var seg in p.Split('/'))
        {
            if (seg.Length == 0 || seg == ".") continue;
            if (seg == ".." && request) { if (outp.Count > 0) outp.RemoveAt(outp.Count - 1); continue; }
            outp.Add(seg);
        }
        return outp;
    }

    /// <summary>Case-insensitive match where "*" is any run of characters; no "*" means exact (user-agent bans).</summary>
    public static bool WildMatch(string pattern, string text)
    {
        var p = pattern.ToLowerInvariant();
        var t = text.ToLowerInvariant();
        if (!p.Contains('*')) return p == t;
        var parts = p.Split('*');
        if (!t.StartsWith(parts[0], StringComparison.Ordinal)) return false;
        var pos = parts[0].Length;
        for (var i = 1; i < parts.Length - 1; i++)
        {
            var idx = t.IndexOf(parts[i], pos, StringComparison.Ordinal);
            if (idx < 0) return false;
            pos = idx + parts[i].Length;
        }
        var last = parts[^1];
        return t.EndsWith(last, StringComparison.Ordinal) && t.Length - last.Length >= pos;
    }

    private static bool SegmentMatch(string pat, string seg)
    {
        if (pat == "*") return true;
        if (!pat.Contains('*')) return string.Equals(pat, seg, StringComparison.Ordinal);
        var parts = pat.Split('*');
        var pos = 0;
        for (var i = 0; i < parts.Length; i++)
        {
            var p = parts[i];
            if (i == 0)
            {
                if (!seg.StartsWith(p, StringComparison.Ordinal)) return false;
                pos = p.Length;
            }
            else if (i == parts.Length - 1)
            {
                return seg.Length - pos >= p.Length && seg.EndsWith(p, StringComparison.Ordinal);
            }
            else
            {
                var idx = seg.IndexOf(p, pos, StringComparison.Ordinal);
                if (idx < 0) return false;
                pos = idx + p.Length;
            }
        }
        return true;
    }
}
