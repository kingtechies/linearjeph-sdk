using System.Security.Cryptography;

namespace LinearJeph.Lof;

public sealed class SecurityHeaderOptions
{
    /// <summary>Extra CSP sources for connect-src, for example the LOF API origin or your own API.</summary>
    public IReadOnlyList<string> ConnectSrc { get; init; } = Array.Empty<string>();
    public bool Hsts { get; init; } = true;
    public int HstsMaxAgeSeconds { get; init; } = 31_536_000;
    public bool HstsPreload { get; init; }
    public string FrameAncestors { get; init; } = "'none'";
}

public sealed record SecureHeaders(IReadOnlyDictionary<string, string> Headers, string CspNonce);

public static class SecurityHeaderBuilder
{
    /// <summary>Returns the header set and the per-response CSP nonce to put on inline scripts.</summary>
    public static SecureHeaders Secure(SecurityHeaderOptions? options = null)
    {
        options ??= new SecurityHeaderOptions();
        var nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
        var connect = options.ConnectSrc.Count > 0 ? "'self' " + string.Join(' ', options.ConnectSrc) : "'self'";
        var csp = $"default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self'; img-src 'self' data:; " +
                  $"connect-src {connect}; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors {options.FrameAncestors}";
        var h = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Content-Security-Policy"] = csp,
            ["X-Content-Type-Options"] = "nosniff",
            ["Referrer-Policy"] = "strict-origin-when-cross-origin",
            ["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()",
            ["X-Frame-Options"] = "DENY",
            ["Cross-Origin-Opener-Policy"] = "same-origin",
            ["Cross-Origin-Resource-Policy"] = "same-origin",
        };
        if (options.Hsts)
            h["Strict-Transport-Security"] = $"max-age={options.HstsMaxAgeSeconds}; includeSubDomains" + (options.HstsPreload ? "; preload" : "");
        return new SecureHeaders(h, nonce);
    }
}
