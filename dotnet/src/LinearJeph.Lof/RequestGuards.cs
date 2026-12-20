using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace LinearJeph.Lof;

/// <summary>HMAC-bound double-submit CSRF tokens: <c>&lt;nonce&gt;.&lt;hmac(secret, "lofcsrf1|session|nonce")&gt;</c>.</summary>
public static class Csrf
{
    public static string Issue(string sessionId, byte[] secret) => Issue(sessionId, secret, Enc.B64Url(RandomNumberGenerator.GetBytes(18)));

    /// <summary>Issues a token over a caller-chosen nonce (deterministic vectors).</summary>
    public static string Issue(string sessionId, byte[] secret, string nonce)
    {
        RequireSecret(secret);
        return nonce + "." + Mac(sessionId, nonce, secret);
    }

    public static bool Verify(string sessionId, byte[] secret, string? token)
    {
        RequireSecret(secret);
        if (token is null || token.Length > 256) return false;
        var p = token.Split('.');
        if (p.Length != 2 || p[0].Length == 0) return false;
        var want = Mac(sessionId, p[0], secret);
        if (p[1].Length != want.Length) return false;
        return CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(want), Encoding.ASCII.GetBytes(p[1]));
    }

    /// <summary>Cookie value and header value must be equal and both valid for the session.</summary>
    public static bool VerifyDoubleSubmit(string sessionId, byte[] secret, string? cookieToken, string? headerToken)
    {
        if (cookieToken is null || headerToken is null) return false;
        var same = cookieToken.Length == headerToken.Length &&
                   CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(cookieToken), Encoding.UTF8.GetBytes(headerToken));
        return same && Verify(sessionId, secret, headerToken);
    }

    private static string Mac(string sessionId, string nonce, byte[] secret) =>
        Enc.B64Url(HMACSHA256.HashData(secret, Encoding.UTF8.GetBytes("lofcsrf1|" + sessionId + "|" + nonce)));

    private static void RequireSecret(byte[] s)
    {
        if (s is null || s.Length < 32) throw new ArgumentException("secret must be at least 32 bytes");
    }
}

public interface INonceStore
{
    /// <summary>Atomically records the nonce. Returns false when it was already present and unexpired.</summary>
    bool TryAdd(string nonce, TimeSpan ttl);
}

public sealed class MemoryNonceStore : INonceStore
{
    private readonly ConcurrentDictionary<string, DateTimeOffset> _seen = new();
    private readonly Func<DateTimeOffset> _clock;
    private readonly int _max;

    public MemoryNonceStore(Func<DateTimeOffset>? clock = null, int maxEntries = 100_000)
    {
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _max = maxEntries;
    }

    public bool TryAdd(string nonce, TimeSpan ttl)
    {
        var now = _clock();
        if (_seen.Count > _max) Sweep(now);
        var added = true;
        _seen.AddOrUpdate(nonce, _ => now + ttl, (_, old) =>
        {
            if (old > now) { added = false; return old; }
            return now + ttl;
        });
        return added;
    }

    private void Sweep(DateTimeOffset now)
    {
        foreach (var kv in _seen) if (kv.Value <= now) _seen.TryRemove(kv.Key, out _);
    }
}

public static class Nonce
{
    /// <summary>True when the nonce is fresh (first use inside the ttl). Empty or oversized nonces are rejected.</summary>
    public static bool Check(INonceStore store, string nonce, TimeSpan ttl)
    {
        if (string.IsNullOrEmpty(nonce) || nonce.Length > 128) return false;
        return store.TryAdd(nonce, ttl);
    }
}

/// <summary>
/// Service-to-service request signing (vectors-v2): header <c>t=&lt;unix&gt;,v1=&lt;hex hmac-sha256(secret,
/// "lofreq1\nMETHOD\npathAndQuery\nt\nsha256hex(body)")&gt;</c>, accepted within a +-300 s tolerance.
/// </summary>
public static class RequestSigning
{
    public const string SignatureHeader = "LOF-Request-Signature";

    public sealed record Signed(long Timestamp, string BodySha256, string Signature)
    {
        /// <summary>The <c>t=...,v1=...</c> header value.</summary>
        public string Header => "t=" + Timestamp.ToString(System.Globalization.CultureInfo.InvariantCulture) + ",v1=" + Signature;
        public IReadOnlyDictionary<string, string> Headers => new Dictionary<string, string> { [SignatureHeader] = Header };
    }

    private static string Canonical(string method, string pathAndQuery, long ts, string bodySha256) =>
        "lofreq1\n" + method.ToUpperInvariant() + "\n" + pathAndQuery + "\n" + ts.ToString(System.Globalization.CultureInfo.InvariantCulture) + "\n" + bodySha256;

    public static Signed Sign(byte[] secret, string method, string pathAndQuery, byte[] body, long? timestamp = null)
    {
        var ts = timestamp ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var bh = Enc.Hex(SHA256.HashData(body));
        var sig = Enc.Hex(HMACSHA256.HashData(secret, Encoding.UTF8.GetBytes(Canonical(method, pathAndQuery, ts, bh))));
        return new Signed(ts, bh, sig);
    }

    public static bool Verify(byte[] secret, string method, string pathAndQuery, byte[] body, long timestamp, string? signature,
        long nowUnix, long toleranceS = 300, INonceStore? replay = null)
    {
        if (signature is null || Math.Abs(nowUnix - timestamp) > toleranceS) return false;
        var bh = Enc.Hex(SHA256.HashData(body));
        var want = HMACSHA256.HashData(secret, Encoding.UTF8.GetBytes(Canonical(method, pathAndQuery, timestamp, bh)));
        var got = Enc.Unhex(signature);
        if (got is null || !CryptographicOperations.FixedTimeEquals(got, want)) return false;
        return replay is null || replay.TryAdd("sig:" + signature, TimeSpan.FromSeconds(toleranceS * 2));
    }

    /// <summary>Verifies a <c>t=...,v1=...</c> header.</summary>
    public static bool VerifyHeader(byte[] secret, string method, string pathAndQuery, byte[] body, string? header,
        long nowUnix, long toleranceS = 300, INonceStore? replay = null)
    {
        if (string.IsNullOrEmpty(header) || header.Length > 512) return false;
        long? t = null; string? v1 = null;
        foreach (var part in header.Split(','))
        {
            var kv = part.Split('=', 2);
            if (kv.Length != 2) return false;
            if (kv[0] == "t" && long.TryParse(kv[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var tv)) t = tv;
            else if (kv[0] == "v1") v1 = kv[1];
        }
        return t is not null && v1 is not null && Verify(secret, method, pathAndQuery, body, t.Value, v1, nowUnix, toleranceS, replay);
    }
}
