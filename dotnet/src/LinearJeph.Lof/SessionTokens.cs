using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace LinearJeph.Lof;

/// <summary>A verified session token's contents.</summary>
public sealed record SessionClaims(string Value, long IssuedAt, long ExpiresAt);

/// <summary>
/// Signed session values (vectors-v2): <c>lofs1.&lt;b64url canonical({exp,iat,v})&gt;.&lt;b64url hmac-sha256(secret, "lofs1." + payload)&gt;</c>.
/// A token is valid while now &lt; exp.
/// </summary>
public static class SessionTokens
{
    public static string Sign(string value, byte[] secret, TimeSpan ttl, DateTimeOffset? now = null)
    {
        RequireSecret(secret);
        if (ttl <= TimeSpan.Zero) throw new ArgumentException("ttl must be positive");
        var iat = (now ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        var payload = new JsonObject { ["exp"] = iat + (long)ttl.TotalSeconds, ["iat"] = iat, ["v"] = value };
        var seg = Enc.B64Url(CanonicalJson.SerializeUtf8(payload));
        return "lofs1." + seg + "." + Enc.B64Url(HMACSHA256.HashData(secret, Encoding.ASCII.GetBytes("lofs1." + seg)));
    }

    /// <summary>Returns the value, or null when the token is tampered, malformed or expired.</summary>
    public static string? Verify(string? token, byte[] secret, DateTimeOffset? now = null) => VerifyClaims(token, secret, now)?.Value;

    /// <summary>Like <see cref="Verify"/> but returns value, iat and exp.</summary>
    public static SessionClaims? VerifyClaims(string? token, byte[] secret, DateTimeOffset? now = null)
    {
        RequireSecret(secret);
        if (token is null || token.Length > 4096) return null;
        var p = token.Split('.');
        if (p.Length != 3 || p[0] != "lofs1") return null;
        var sig = Enc.FromB64Url(p[2]);
        if (sig is null) return null;
        if (!CryptographicOperations.FixedTimeEquals(HMACSHA256.HashData(secret, Encoding.ASCII.GetBytes("lofs1." + p[1])), sig)) return null;
        var raw = Enc.FromB64Url(p[1]);
        if (raw is null) return null;
        try
        {
            if (JsonNode.Parse(Enc.Utf8.GetString(raw)) is not JsonObject o) return null;
            var exp = o["exp"]?.GetValue<long>();
            var iat = o["iat"]?.GetValue<long>();
            var v = o["v"]?.GetValue<string>();
            if (exp is null || iat is null || v is null) return null;
            if ((now ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds() >= exp) return null;
            return new SessionClaims(v, iat.Value, exp.Value);
        }
        catch (Exception e) when (e is System.Text.Json.JsonException or InvalidOperationException or FormatException or DecoderFallbackException)
        {
            return null;
        }
    }

    private static void RequireSecret(byte[] secret)
    {
        if (secret is null || secret.Length < 32) throw new ArgumentException("secret must be at least 32 bytes");
    }
}

public enum SameSiteMode { Lax, Strict, None }

/// <summary>Cookie attribute builder. Defaults are the safe ones: Secure, HttpOnly, SameSite=Lax, Path=/.</summary>
public sealed class CookieSettings
{
    public bool Secure { get; init; } = true;
    public bool HttpOnly { get; init; } = true;
    public SameSiteMode SameSite { get; init; } = SameSiteMode.Lax;
    public string Path { get; init; } = "/";
    public string? Domain { get; init; }
    public TimeSpan? MaxAge { get; init; }
    /// <summary>Adds the __Host- prefix, which forces Secure, Path=/ and no Domain.</summary>
    public bool HostPrefix { get; init; }
}

public static class Cookies
{
    /// <summary>Builds a Set-Cookie header value. Throws when the combination is unsafe or the value needs escaping.</summary>
    public static string Build(string name, string value, CookieSettings? s = null)
    {
        s ??= new CookieSettings();
        if (string.IsNullOrEmpty(name) || name.Any(c => c <= 0x20 || c >= 0x7f || "()<>@,;:\\\"/[]?={}".Contains(c)))
            throw new ArgumentException("invalid cookie name");
        foreach (var c in value) if (c <= 0x20 || c >= 0x7f || c is '"' or ',' or ';' or '\\') throw new ArgumentException("cookie value must be token-safe (use base64url)");
        var host = s.HostPrefix || name.StartsWith("__Host-", StringComparison.Ordinal);
        if (host)
        {
            if (!s.Secure || s.Path != "/" || s.Domain is not null) throw new ArgumentException("__Host- cookies need Secure, Path=/ and no Domain");
            if (!name.StartsWith("__Host-", StringComparison.Ordinal)) name = "__Host-" + name;
        }
        if (s.SameSite == SameSiteMode.None && !s.Secure) throw new ArgumentException("SameSite=None requires Secure");
        if (s.Path.Contains(';') || (s.Domain?.Contains(';') ?? false)) throw new ArgumentException("invalid attribute");
        var sb = new StringBuilder(name).Append('=').Append(value).Append("; Path=").Append(s.Path);
        if (s.Domain is not null) sb.Append("; Domain=").Append(s.Domain);
        if (s.MaxAge is { } m) sb.Append("; Max-Age=").Append((long)m.TotalSeconds);
        if (s.Secure) sb.Append("; Secure");
        if (s.HttpOnly) sb.Append("; HttpOnly");
        sb.Append("; SameSite=").Append(s.SameSite);
        return sb.ToString();
    }
}
