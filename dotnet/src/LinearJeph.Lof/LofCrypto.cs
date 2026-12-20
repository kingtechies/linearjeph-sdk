using System.Security.Cryptography;
using System.Text;

namespace LinearJeph.Lof;

/// <summary>
/// PIN hashing, webhook verification and AES-256-GCM sealing.
/// <para>
/// PIN hashing uses PBKDF2-SHA256 at 600000 iterations, the same format as the Java SDK:
/// <c>pbkdf2-sha256$600000$salt_b64$hash_b64</c> (standard padded base64, 16-byte salt, 32-byte hash).
/// Hashes are interchangeable between the .NET and Java SDKs (both verified by their test suites and by a
/// shared known-answer vector). They are NOT interchangeable with the scrypt hashes written by other LOF SDKs.
/// </para>
/// </summary>
public static class LofCrypto
{
    public const int Pbkdf2Iterations = 600_000;
    private const int SaltBytes = 16;
    private const int HashBytes = 32;
    private const int MaxIterations = 5_000_000;

    public static string HashPin(string pin)
    {
        if (string.IsNullOrEmpty(pin)) throw new ArgumentException("pin required");
        var salt = RandomNumberGenerator.GetBytes(SaltBytes);
        return HashPinWithSalt(pin, salt, Pbkdf2Iterations);
    }

    internal static string HashPinWithSalt(string pin, byte[] salt, int iterations)
    {
        var h = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(pin), salt, iterations, HashAlgorithmName.SHA256, HashBytes);
        return $"pbkdf2-sha256${iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(h)}";
    }

    /// <summary>Constant-time verify. False for any malformed or foreign (scrypt) hash.</summary>
    public static bool VerifyPin(string? pin, string? stored)
    {
        if (pin is null || stored is null) return false;
        var p = stored.Split('$');
        if (p.Length != 4 || p[0] != "pbkdf2-sha256") return false;
        if (!int.TryParse(p[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var iter)) return false;
        if (iter < 1 || iter > MaxIterations) return false;
        try
        {
            var salt = Convert.FromBase64String(p[2]);
            var want = Convert.FromBase64String(p[3]);
            if (salt.Length == 0 || want.Length == 0) return false;
            var got = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(pin), salt, iter, HashAlgorithmName.SHA256, want.Length);
            return CryptographicOperations.FixedTimeEquals(got, want);
        }
        catch (FormatException) { return false; }
    }

    public const string WebhookHeaderName = "LOF-Signature";

    /// <summary>Header <c>t=&lt;unix&gt;,v1=&lt;hex hmac-sha256(secret, "&lt;t&gt;.&lt;body&gt;")&gt;</c>.</summary>
    public static bool VerifyWebhook(string? secret, string? body, string? header, long nowUnix, long toleranceS = 300)
    {
        if (secret is null || body is null || header is null) return false;
        long? t = null;
        var sigs = new List<string>();
        foreach (var part in header.Split(','))
        {
            var eq = part.IndexOf('=');
            if (eq < 0) continue;
            var k = part[..eq].Trim();
            var v = part[(eq + 1)..].Trim();
            if (k == "t")
            {
                if (!long.TryParse(v, System.Globalization.NumberStyles.AllowLeadingSign, System.Globalization.CultureInfo.InvariantCulture, out var parsed)) return false;
                t = parsed;
            }
            else if (k == "v1") sigs.Add(v);
        }
        if (t is null || sigs.Count == 0) return false;
        if (Math.Abs(nowUnix - t.Value) > toleranceS) return false;
        var want = Hmac(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(t.Value + "." + body));
        var ok = false;
        foreach (var s in sigs)
        {
            var got = Enc.Unhex(s);
            if (got is not null && CryptographicOperations.FixedTimeEquals(got, want)) ok = true;
        }
        return ok;
    }

    /// <summary>Builds a valid header, for tests and for services that send LOF-style webhooks.</summary>
    public static string SignWebhook(string secret, string body, long unix) =>
        $"t={unix},v1={Enc.Hex(Hmac(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(unix + "." + body)))}";

    internal static byte[] Hmac(byte[] key, byte[] msg) => HMACSHA256.HashData(key, msg);

    /// <summary>AES-256-GCM. Output <c>lofe1.&lt;nonce_b64&gt;.&lt;ct_b64&gt;</c> (ct includes the 16-byte tag), standard padded base64.</summary>
    public static string Seal(byte[] key32, byte[] plaintext, byte[]? aad = null)
    {
        RequireKey(key32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var ct = new byte[plaintext.Length];
        var tag = new byte[16];
        using var gcm = new AesGcm(key32, 16);
        gcm.Encrypt(nonce, plaintext, ct, tag, aad is { Length: > 0 } ? aad : null);
        var all = new byte[ct.Length + 16];
        Buffer.BlockCopy(ct, 0, all, 0, ct.Length);
        Buffer.BlockCopy(tag, 0, all, ct.Length, 16);
        return "lofe1." + Convert.ToBase64String(nonce) + "." + Convert.ToBase64String(all);
    }

    /// <summary>Throws <see cref="LofException"/> (code decrypt_failed) on a wrong key, wrong aad or tampering.</summary>
    public static byte[] Open(byte[] key32, string? sealedValue, byte[]? aad = null)
    {
        RequireKey(key32);
        var p = sealedValue?.Split('.') ?? Array.Empty<string>();
        if (p.Length != 3 || p[0] != "lofe1") throw new LofException(0, "decrypt_failed", "malformed sealed value");
        try
        {
            var nonce = Convert.FromBase64String(p[1]);
            var all = Convert.FromBase64String(p[2]);
            if (nonce.Length != 12 || all.Length < 16) throw new LofException(0, "decrypt_failed", "malformed sealed value");
            var ct = all.AsSpan(0, all.Length - 16);
            var tag = all.AsSpan(all.Length - 16);
            var pt = new byte[ct.Length];
            using var gcm = new AesGcm(key32, 16);
            gcm.Decrypt(nonce, ct, tag, pt, aad is { Length: > 0 } ? aad : null);
            return pt;
        }
        catch (Exception e) when (e is CryptographicException or FormatException)
        {
            throw new LofException(0, "decrypt_failed", "could not open sealed value");
        }
    }

    private static void RequireKey(byte[] key)
    {
        if (key is null || key.Length != 32) throw new ArgumentException("key must be 32 bytes");
    }
}
