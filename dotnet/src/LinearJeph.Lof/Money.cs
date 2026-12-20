using System.Numerics;
using System.Text;

namespace LinearJeph.Lof;

/// <summary>Integer kobo helpers. Never a float or decimal. All arithmetic is overflow-checked (throws <see cref="OverflowException"/>).</summary>
public static class Money
{
    private static bool IsDigit(char c) => c >= '0' && c <= '9';

    private static FormatException Invalid() => new("invalid amount");

    /// <summary>Parses "-?(0|[1-9]\d{0,15})(\.\d{1,2})?" to kobo. Rejects floats, exponents, commas, spaces.</summary>
    public static long Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        int i = 0, n = text.Length;
        var neg = false;
        if (i < n && text[i] == '-') { neg = true; i++; }
        var start = i;
        while (i < n && IsDigit(text[i])) i++;
        var intLen = i - start;
        if (intLen == 0 || intLen > 16) throw Invalid();
        if (intLen > 1 && text[start] == '0') throw Invalid();
        var whole = long.Parse(text.AsSpan(start, intLen), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture);
        long frac = 0;
        if (i < n)
        {
            if (text[i] != '.') throw Invalid();
            i++;
            var fs = i;
            while (i < n && IsDigit(text[i])) i++;
            var fl = i - fs;
            if (i != n || fl < 1 || fl > 2) throw Invalid();
            frac = long.Parse(text.AsSpan(fs, fl), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture);
            if (fl == 1) frac *= 10;
        }
        var kobo = checked(whole * 100L + frac);
        return neg ? -kobo : kobo;
    }

    public static bool TryParse(string? text, out long kobo)
    {
        kobo = 0;
        if (text is null) return false;
        try { kobo = Parse(text); return true; }
        catch (Exception e) when (e is FormatException or OverflowException) { return false; }
    }

    /// <summary>Formats kobo as "12.30".</summary>
    public static string Format(long kobo)
    {
        var neg = kobo < 0;
        var abs = neg ? -(BigInteger)kobo : kobo;
        var q = abs / 100;
        var r = (int)(abs % 100);
        var sb = new StringBuilder();
        if (neg) sb.Append('-');
        sb.Append(q.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append('.');
        if (r < 10) sb.Append('0');
        sb.Append(r.ToString(System.Globalization.CultureInfo.InvariantCulture));
        return sb.ToString();
    }

    public static long Add(long a, long b) => checked(a + b);

    public static long Sub(long a, long b) => checked(a - b);

    public static long Mul(long a, long k) => checked(a * k);

    /// <summary>Largest-remainder split; ties go to the lower index. The parts always sum to total.</summary>
    public static long[] Allocate(long total, params long[] ratios)
    {
        if (total < 0) throw new ArgumentException("total must be >= 0");
        if (ratios is null || ratios.Length == 0) throw new ArgumentException("ratios required");
        BigInteger sum = 0;
        foreach (var r in ratios)
        {
            if (r < 0) throw new ArgumentException("ratios must be >= 0");
            sum += r;
        }
        if (sum.IsZero) throw new ArgumentException("ratios must not all be zero");
        var n = ratios.Length;
        var parts = new long[n];
        var rem = new BigInteger[n];
        long allocated = 0;
        for (var i = 0; i < n; i++)
        {
            var prod = (BigInteger)total * ratios[i];
            var q = BigInteger.DivRem(prod, sum, out var rm);
            parts[i] = checked((long)q);
            rem[i] = rm;
            allocated = checked(allocated + parts[i]);
        }
        var left = total - allocated;
        while (left > 0)
        {
            var best = 0;
            for (var i = 1; i < n; i++) if (rem[i] > rem[best]) best = i;
            parts[best]++;
            rem[best] = -1;
            left--;
        }
        return parts;
    }

    /// <summary>Fee in basis points, half-up: (amount*bps+5000) / 10000.</summary>
    public static long FeeBps(long amountKobo, long bps)
    {
        if (amountKobo < 0 || bps < 0) throw new ArgumentException("amount and bps must be >= 0");
        return checked(amountKobo * bps + 5000L) / 10000L;
    }
}
