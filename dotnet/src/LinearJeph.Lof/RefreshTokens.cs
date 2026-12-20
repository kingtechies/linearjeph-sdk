using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace LinearJeph.Lof;

public sealed record RefreshRecord(string Family, string TokenHash, long ExpiresAt, bool Used);

/// <summary>Pluggable refresh-token store. Implementations must make <see cref="MarkUsed"/> atomic (compare-and-set).</summary>
public interface IRefreshStore
{
    void Save(RefreshRecord record);
    RefreshRecord? Get(string tokenHash);
    /// <summary>Atomically flips Used false->true. Returns false when it was already used.</summary>
    bool MarkUsed(string tokenHash);
    void RevokeFamily(string family);
    bool IsRevoked(string family);
}

public sealed class MemoryRefreshStore : IRefreshStore
{
    private readonly ConcurrentDictionary<string, RefreshRecord> _rows = new();
    private readonly ConcurrentDictionary<string, bool> _revoked = new();
    private readonly object _gate = new();

    public void Save(RefreshRecord record) => _rows[record.TokenHash] = record;
    public RefreshRecord? Get(string tokenHash) => _rows.TryGetValue(tokenHash, out var r) ? r : null;
    public bool MarkUsed(string tokenHash)
    {
        lock (_gate)
        {
            if (!_rows.TryGetValue(tokenHash, out var r) || r.Used) return false;
            _rows[tokenHash] = r with { Used = true };
            return true;
        }
    }
    public void RevokeFamily(string family) => _revoked[family] = true;
    public bool IsRevoked(string family) => _revoked.ContainsKey(family);
}

public sealed class RefreshReuseException : Exception
{
    public string Family { get; }
    public RefreshReuseException(string family) : base("refresh token reuse detected; family revoked") { Family = family; }
}

public sealed class RefreshInvalidException : Exception
{
    public RefreshInvalidException(string message) : base(message) { }
}

/// <summary>Refresh-token rotation with reuse detection: replaying a spent token revokes the whole family.</summary>
public static class RefreshTokens
{
    public static readonly TimeSpan DefaultTtl = TimeSpan.FromDays(30);

    private static string Hash(string token) => Enc.Hex(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    public static string Issue(string family, IRefreshStore store, TimeSpan? ttl = null, DateTimeOffset? now = null)
    {
        if (string.IsNullOrEmpty(family) || family.Contains('.')) throw new ArgumentException("family must be non-empty and contain no dots");
        var token = "lofr1." + family + "." + Enc.B64Url(RandomNumberGenerator.GetBytes(32));
        var exp = (now ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds() + (long)(ttl ?? DefaultTtl).TotalSeconds;
        store.Save(new RefreshRecord(family, Hash(token), exp, false));
        return token;
    }

    /// <summary>Returns the new token for the same family. Throws <see cref="RefreshReuseException"/> on replay.</summary>
    public static string Rotate(string token, IRefreshStore store, TimeSpan? ttl = null, DateTimeOffset? now = null)
    {
        var rec = Validate(token, store, now);
        if (!store.MarkUsed(rec.TokenHash))
        {
            store.RevokeFamily(rec.Family);
            throw new RefreshReuseException(rec.Family);
        }
        return Issue(rec.Family, store, ttl, now);
    }

    private static RefreshRecord Validate(string token, IRefreshStore store, DateTimeOffset? now)
    {
        var p = token?.Split('.') ?? Array.Empty<string>();
        if (p.Length != 3 || p[0] != "lofr1") throw new RefreshInvalidException("malformed refresh token");
        var rec = store.Get(Hash(token!)) ?? throw new RefreshInvalidException("unknown refresh token");
        if (rec.Family != p[1]) throw new RefreshInvalidException("unknown refresh token");
        if (store.IsRevoked(rec.Family)) throw new RefreshInvalidException("refresh family revoked");
        if ((now ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds() >= rec.ExpiresAt) throw new RefreshInvalidException("refresh token expired");
        if (rec.Used)
        {
            store.RevokeFamily(rec.Family);
            throw new RefreshReuseException(rec.Family);
        }
        return rec;
    }
}
