using System.Text;

namespace LinearJeph.Lof;

/// <summary>Small encoding helpers shared by the crypto and token code.</summary>
internal static class Enc
{
    public static readonly UTF8Encoding Utf8 = new(false, true);

    public static string B64Url(ReadOnlySpan<byte> b) =>
        Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Strict base64url decode (no padding, URL alphabet only). Returns null when malformed.</summary>
    public static byte[]? FromB64Url(string s)
    {
        if (s.Length == 0) return Array.Empty<byte>();
        foreach (var c in s)
        {
            var ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!ok) return null;
        }
        var t = s.Replace('-', '+').Replace('_', '/');
        switch (t.Length % 4)
        {
            case 2: t += "=="; break;
            case 3: t += "="; break;
            case 1: return null;
        }
        try { return Convert.FromBase64String(t); }
        catch (FormatException) { return null; }
    }

    public static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexString(b).ToLowerInvariant();

    public static byte[]? Unhex(string s)
    {
        if (s.Length % 2 != 0) return null;
        try { return Convert.FromHexString(s); }
        catch (FormatException) { return null; }
    }
}
