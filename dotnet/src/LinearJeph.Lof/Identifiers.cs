using System.Security.Cryptography;
using System.Text;

namespace LinearJeph.Lof;

/// <summary>LOF identifier tokens (lofh1_), normalisation and masking. See docs/lof/CONTRACT.md section 2.</summary>
public static class Identifiers
{
    public const string TokenPrefix = "lofh1_";

    private static ArgumentException Bad(string kind) => new($"invalid {kind}");

    private static bool IsDigit(char c) => c >= '0' && c <= '9';

    private static string DigitsOnly(string s)
    {
        var b = new StringBuilder(s.Length);
        foreach (var c in s) if (IsDigit(c)) b.Append(c);
        return b.ToString();
    }

    private static bool AllDigits(string s)
    {
        if (s.Length == 0) return false;
        foreach (var c in s) if (!IsDigit(c)) return false;
        return true;
    }

    /// <summary>Returns the canonical form for the kind, or throws <see cref="ArgumentException"/>.</summary>
    public static string Normalize(string kind, string value)
    {
        ArgumentNullException.ThrowIfNull(kind);
        ArgumentNullException.ThrowIfNull(value);
        switch (kind)
        {
            case "bvn":
            case "nin":
            {
                var d = DigitsOnly(value);
                if (d.Length != 11) throw Bad(kind);
                return d;
            }
            case "phone":
            {
                var d = DigitsOnly(value);
                if (d.Length == 11 && d[0] == '0') d = "234" + d[1..];
                else if (d.Length == 10 && "789".Contains(d[0])) d = "234" + d;
                if (d.Length != 13 || !d.StartsWith("234", StringComparison.Ordinal)) throw Bad(kind);
                return d;
            }
            case "email": return NormalizeEmail(value);
            case "account": return NormalizeAccount(value);
            case "device":
            {
                var t = value.Trim();
                if (t.Length == 0 || t.Length > 256) throw Bad(kind);
                return t;
            }
            case "ip": return NormalizeIp(value);
            default: throw new ArgumentException("unknown kind: " + kind);
        }
    }

    private static string NormalizeEmail(string value)
    {
        var s = value.Trim().ToLowerInvariant();
        var at = s.IndexOf('@');
        if (at < 0 || at != s.LastIndexOf('@')) throw Bad("email");
        var local = s[..at];
        var domain = s[(at + 1)..];
        var plus = local.IndexOf('+');
        if (plus >= 0) local = local[..plus];
        if (domain == "googlemail.com") domain = "gmail.com";
        if (domain == "gmail.com") local = local.Replace(".", "", StringComparison.Ordinal);
        if (local.Length == 0 || !domain.Contains('.') || domain.StartsWith('.') || domain.EndsWith('.')) throw Bad("email");
        return local + "@" + domain;
    }

    private static string NormalizeAccount(string value)
    {
        var s = value.Trim();
        var sep = -1;
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            if (c is ':' or '/' or '-')
            {
                if (sep >= 0) throw Bad("account");
                sep = i;
            }
        }
        if (sep < 0) throw Bad("account");
        var bank = s[..sep];
        var acct = s[(sep + 1)..];
        if (!(bank.Length == 3 || bank.Length == 6) || !AllDigits(bank)) throw Bad("account");
        if (acct.Length != 10 || !AllDigits(acct)) throw Bad("account");
        if (bank.Length == 3) bank = "000" + bank;
        return bank + ":" + acct;
    }

    // ---- IP canonicalisation (IPv4 dotted quad, IPv6 compressed per RFC 5952) ----

    private static int[]? ParseV4(string s)
    {
        var p = s.Split('.');
        if (p.Length != 4) return null;
        var o = new int[4];
        for (var i = 0; i < 4; i++)
        {
            var t = p[i];
            if (t.Length is 0 or > 3 || !AllDigits(t)) return null;
            if (t.Length > 1 && t[0] == '0') return null;
            var v = int.Parse(t, System.Globalization.CultureInfo.InvariantCulture);
            if (v > 255) return null;
            o[i] = v;
        }
        return o;
    }

    private static List<int>? Groups(string part, bool allowV4Last)
    {
        var res = new List<int>();
        if (part.Length == 0) return res;
        var toks = part.Split(':');
        for (var i = 0; i < toks.Length; i++)
        {
            var t = toks[i];
            if (allowV4Last && i == toks.Length - 1 && t.Contains('.'))
            {
                var v4 = ParseV4(t);
                if (v4 is null) return null;
                res.Add((v4[0] << 8) | v4[1]);
                res.Add((v4[2] << 8) | v4[3]);
                continue;
            }
            if (t.Length is 0 or > 4) return null;
            var v = 0;
            foreach (var ch in t)
            {
                int d;
                if (ch >= '0' && ch <= '9') d = ch - '0';
                else if (ch >= 'a' && ch <= 'f') d = ch - 'a' + 10;
                else if (ch >= 'A' && ch <= 'F') d = ch - 'A' + 10;
                else return null;
                v = v * 16 + d;
            }
            res.Add(v);
        }
        return res;
    }

    private static string NormalizeIp(string value)
    {
        var s = value.Trim();
        if (!s.Contains(':'))
        {
            var o = ParseV4(s) ?? throw Bad("ip");
            return $"{o[0]}.{o[1]}.{o[2]}.{o[3]}";
        }
        var dc = s.IndexOf("::", StringComparison.Ordinal);
        if (dc != s.LastIndexOf("::", StringComparison.Ordinal)) throw Bad("ip");
        var g = new int[8];
        if (dc < 0)
        {
            var all = Groups(s, true);
            if (all is null || all.Count != 8) throw Bad("ip");
            for (var i = 0; i < 8; i++) g[i] = all[i];
        }
        else
        {
            var head = Groups(s[..dc], false);
            var tail = Groups(s[(dc + 2)..], true);
            if (head is null || tail is null || head.Count + tail.Count > 7) throw Bad("ip");
            for (var i = 0; i < head.Count; i++) g[i] = head[i];
            for (var i = 0; i < tail.Count; i++) g[8 - tail.Count + i] = tail[i];
        }
        int bestStart = -1, bestLen = 0;
        for (var i = 0; i < 8;)
        {
            if (g[i] != 0) { i++; continue; }
            var j = i;
            while (j < 8 && g[j] == 0) j++;
            if (j - i > bestLen) { bestLen = j - i; bestStart = i; }
            i = j;
        }
        if (bestLen < 2) bestStart = -1;
        var b = new StringBuilder();
        for (var i = 0; i < 8; i++)
        {
            if (i == bestStart)
            {
                b.Append("::");
                i += bestLen - 1;
                continue;
            }
            if (b.Length > 0 && b[^1] != ':') b.Append(':');
            b.Append(g[i].ToString("x", System.Globalization.CultureInfo.InvariantCulture));
        }
        return b.ToString();
    }

    // ---- tokens and masks ----

    /// <summary>"lofh1_" + hex(SHA256("lof:v1:" + kind + ":" + normalized)).</summary>
    public static string Tokenize(string kind, string value)
    {
        var n = Normalize(kind, value);
        var h = SHA256.HashData(Encoding.UTF8.GetBytes("lof:v1:" + kind + ":" + n));
        return TokenPrefix + Convert.ToHexString(h).ToLowerInvariant();
    }

    /// <summary>True when the string has the shape of a lofh1_ token.</summary>
    public static bool IsToken(string? s)
    {
        if (s is null || s.Length != TokenPrefix.Length + 64 || !s.StartsWith(TokenPrefix, StringComparison.Ordinal)) return false;
        for (var i = TokenPrefix.Length; i < s.Length; i++)
        {
            var c = s[i];
            if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f')) return false;
        }
        return true;
    }

    /// <summary>Display mask: bvn/nin 222*****678, phone +234803****567, email a***@example.ng, account 012****789.</summary>
    public static string Mask(string kind, string value)
    {
        var n = Normalize(kind, value);
        switch (kind)
        {
            case "bvn":
            case "nin":
                return n[..3] + "*****" + n[8..];
            case "phone":
                return "+" + n[..6] + "****" + n[10..];
            case "email":
            {
                var at = n.IndexOf('@');
                return n[0] + "***" + n[at..];
            }
            case "account":
            {
                var acct = n[(n.IndexOf(':') + 1)..];
                return acct[..3] + "****" + acct[7..];
            }
            default:
                throw new ArgumentException("mask is not defined for kind: " + kind);
        }
    }
}
