using System.Numerics;
using System.Security.Cryptography;

namespace LinearJeph.Lof;

/// <summary>Verify-only Ed25519 (RFC 8032, cofactorless check) in managed code: the .NET base class library has no Ed25519.</summary>
internal static class Ed25519
{
    private static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
    private static readonly BigInteger L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493");
    private static readonly BigInteger D = Mod(-121665 * Inv(121666));
    private static readonly BigInteger I = BigInteger.ModPow(2, (P - 1) / 4, P);

    private readonly record struct Pt(BigInteger X, BigInteger Y, BigInteger Z, BigInteger T);

    private static BigInteger Mod(BigInteger a) { var r = a % P; return r < 0 ? r + P : r; }
    private static BigInteger Inv(BigInteger a) => BigInteger.ModPow(((a % P) + P) % P, P - 2, P);

    private static Pt Add(Pt p, Pt q)
    {
        var a = Mod((p.Y - p.X) * (q.Y - q.X));
        var b = Mod((p.Y + p.X) * (q.Y + q.X));
        var c = Mod(2 * D * p.T * q.T);
        var d = Mod(2 * p.Z * q.Z);
        var e = b - a; var f = d - c; var g = d + c; var h = b + a;
        return new Pt(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h));
    }

    private static Pt Mul(BigInteger s, Pt p)
    {
        var q = new Pt(0, 1, 1, 0);
        while (s > 0)
        {
            if (!s.IsEven) q = Add(q, p);
            p = Add(p, p);
            s >>= 1;
        }
        return q;
    }

    private static bool Eq(Pt p, Pt q) =>
        Mod(p.X * q.Z - q.X * p.Z) == 0 && Mod(p.Y * q.Z - q.Y * p.Z) == 0;

    private static BigInteger LittleEndian(ReadOnlySpan<byte> b) => new(b, isUnsigned: true, isBigEndian: false);

    private static Pt? Decode(ReadOnlySpan<byte> s)
    {
        if (s.Length != 32) return null;
        var sign = (s[31] >> 7) & 1;
        Span<byte> t = stackalloc byte[32];
        s.CopyTo(t);
        t[31] &= 0x7f;
        var y = LittleEndian(t);
        if (y >= P) return null;
        var y2 = y * y % P;
        var xx = Mod((y2 - 1) * Inv(D * y2 + 1));
        var x = BigInteger.ModPow(xx, (P + 3) / 8, P);
        if (Mod(x * x - xx) != 0) x = x * I % P;
        if (Mod(x * x - xx) != 0) return null;
        if (x.IsZero && sign == 1) return null;
        if ((x.IsEven ? 0 : 1) != sign) x = Mod(-x);
        return new Pt(x, y, 1, x * y % P);
    }

    private static readonly Pt B = BasePoint();

    private static Pt BasePoint()
    {
        var y = Mod(4 * Inv(5));
        var y2 = y * y % P;
        var xx = Mod((y2 - 1) * Inv(D * y2 + 1));
        var x = BigInteger.ModPow(xx, (P + 3) / 8, P);
        if (Mod(x * x - xx) != 0) x = x * I % P;
        if (!x.IsEven) x = Mod(-x);
        return new Pt(x, y, 1, x * y % P);
    }

    public static bool Verify(byte[] publicKey, byte[] message, byte[] signature)
    {
        if (publicKey.Length != 32 || signature.Length != 64) return false;
        var a = Decode(publicKey);
        var r = Decode(signature.AsSpan(0, 32));
        if (a is null || r is null) return false;
        var s = LittleEndian(signature.AsSpan(32, 32));
        if (s >= L) return false;
        var h = new byte[64 + message.Length];
        Array.Copy(signature, 0, h, 0, 32);
        Array.Copy(publicKey, 0, h, 32, 32);
        Array.Copy(message, 0, h, 64, message.Length);
        var k = LittleEndian(SHA512.HashData(h)) % L;
        return Eq(Mul(s, B), Add(r.Value, Mul(k, a.Value)));
    }
}
