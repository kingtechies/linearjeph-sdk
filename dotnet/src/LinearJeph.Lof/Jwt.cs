using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace LinearJeph.Lof;

public enum JwtKeyKind { Oct, Rsa, EcP256, Ed25519 }

/// <summary>A verification or signing key. The key type decides which algorithms may use it (no alg/key confusion).</summary>
public sealed class JwtKey
{
    public string? Kid { get; }
    public JwtKeyKind Kind { get; }
    internal byte[]? Secret { get; }
    internal RSA? Rsa { get; }
    internal ECDsa? Ec { get; }
    internal byte[]? EdPublic { get; }

    private JwtKey(string? kid, JwtKeyKind kind, byte[]? secret, RSA? rsa, ECDsa? ec, byte[]? ed = null)
    {
        Kid = kid; Kind = kind; Secret = secret; Rsa = rsa; Ec = ec; EdPublic = ed;
    }

    /// <summary>Raw 32-byte Ed25519 public key (verify only).</summary>
    public static JwtKey FromEd25519Public(byte[] publicKey, string? kid = null)
    {
        if (publicKey is null || publicKey.Length != 32) throw new ArgumentException("Ed25519 public key must be 32 bytes");
        return new JwtKey(kid, JwtKeyKind.Ed25519, null, null, null, (byte[])publicKey.Clone());
    }

    private static readonly byte[] EdSpkiPrefix = { 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00 };

    /// <summary>Public key from a PEM "PUBLIC KEY" block: RSA, P-256 EC or Ed25519 (verify only).</summary>
    public static JwtKey FromPublicPem(string pem, string? kid = null)
    {
        ArgumentNullException.ThrowIfNull(pem);
        var body = string.Concat(pem.Split('\n').Where(l => !l.StartsWith("-----", StringComparison.Ordinal))).Trim();
        var der = Convert.FromBase64String(body);
        if (der.Length == 44 && der.AsSpan(0, 12).SequenceEqual(EdSpkiPrefix)) return FromEd25519Public(der[12..], kid);
        try { var rsa = RSA.Create(); rsa.ImportSubjectPublicKeyInfo(der, out _); return FromRsa(rsa, kid); }
        catch (CryptographicException) { }
        var ec = ECDsa.Create();
        ec.ImportSubjectPublicKeyInfo(der, out _);
        return FromEcdsa(ec, kid);
    }

    /// <summary>HMAC secret. RFC 7518 section 3.2: at least 32 bytes for HS256.</summary>
    public static JwtKey FromSecret(byte[] secret, string? kid = null)
    {
        if (secret is null || secret.Length < 32) throw new ArgumentException("HS256 secret must be at least 32 bytes");
        return new JwtKey(kid, JwtKeyKind.Oct, (byte[])secret.Clone(), null, null);
    }

    public static JwtKey FromRsa(RSA rsa, string? kid = null)
    {
        ArgumentNullException.ThrowIfNull(rsa);
        if (rsa.KeySize < 2048) throw new ArgumentException("RSA key must be at least 2048 bits");
        return new JwtKey(kid, JwtKeyKind.Rsa, null, rsa, null);
    }

    public static JwtKey FromEcdsa(ECDsa ec, string? kid = null)
    {
        ArgumentNullException.ThrowIfNull(ec);
        if (ec.KeySize != 256) throw new ArgumentException("ES256 needs a P-256 key");
        return new JwtKey(kid, JwtKeyKind.EcP256, null, null, ec);
    }
}

public sealed class JwtOptions
{
    /// <summary>Required allowlist, for example ["RS256"]. "none" is never accepted, even if listed.</summary>
    public IReadOnlyCollection<string> Algorithms { get; init; } = Array.Empty<string>();
    public string? Issuer { get; init; }
    /// <summary>The token's aud must contain at least one of these.</summary>
    public IReadOnlyCollection<string>? Audience { get; init; }
    /// <summary>When set, iat is required and the token may not be older than this.</summary>
    public TimeSpan? MaxAge { get; init; }
    /// <summary>Clock skew allowance in seconds, 0 to 60.</summary>
    public int LeewaySeconds { get; init; }
    public bool RequireExp { get; init; } = true;
    public Func<DateTimeOffset>? Clock { get; init; }
}

public sealed class JwtException : Exception
{
    public string Code { get; }
    public JwtException(string code, string message) : base(message) { Code = code; }

    /// <summary>The cross-language error code from vectors-v2 (jwt_expired, jwt_claim, ...).</summary>
    public string ContractCode => Code switch
    {
        "malformed" or "bad_header" => "jwt_malformed",
        "too_large" => "jwt_too_large",
        "bad_alg" => "jwt_alg_not_allowed",
        "crit" => "jwt_crit",
        "unknown_kid" => "jwt_unknown_kid",
        "alg_key_mismatch" => "jwt_key_mismatch",
        "bad_signature" => "jwt_bad_signature",
        "expired" => "jwt_expired",
        "too_old" => "jwt_max_age",
        _ => "jwt_claim",
    };
}

public sealed record JwtResult(JsonObject Header, JsonObject Claims);

/// <summary>
/// JWT verification and signing (CONTRACT-v2 section J). Supports HS256, RS256 and ES256.
/// EdDSA is verify-only, using a managed Ed25519 implementation (the .NET base class library has no Ed25519).
/// </summary>
public static class Jwt
{
    public const int MaxTokenBytes = 8192;
    private static readonly HashSet<string> Supported = new(StringComparer.Ordinal) { "HS256", "RS256", "ES256", "EdDSA" };
    private static readonly JsonDocumentOptions DocOpts = new() { MaxDepth = 16 };

    public static JwtResult Verify(string token, IEnumerable<JwtKey> keys, JwtOptions options)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(options);
        ValidateOptions(options);
        if (string.IsNullOrEmpty(token)) throw new JwtException("malformed", "token required");
        if (token.Length > MaxTokenBytes) throw new JwtException("too_large", "token too large");
        var parts = token.Split('.');
        if (parts.Length != 3) throw new JwtException("malformed", "token must have three segments");

        var header = ParseObject(parts[0], "header");
        var alg = header["alg"] is JsonValue av && av.TryGetValue<string>(out var a) ? a : null;
        if (alg is null) throw new JwtException("bad_alg", "alg missing");
        if (alg.Equals("none", StringComparison.OrdinalIgnoreCase)) throw new JwtException("bad_alg", "alg none is never accepted");
        if (!options.Algorithms.Contains(alg, StringComparer.Ordinal) || !Supported.Contains(alg))
            throw new JwtException("bad_alg", "alg not allowed");
        if (header.ContainsKey("crit")) throw new JwtException("crit", "crit header is not supported");
        if (header.ContainsKey("jku") || header.ContainsKey("jwk") || header.ContainsKey("x5u") || header.ContainsKey("x5c"))
            throw new JwtException("bad_header", "embedded or remote key headers are refused");

        var kid = header["kid"] is JsonValue kv && kv.TryGetValue<string>(out var k) ? k : null;
        var list = keys.ToList();
        JwtKey key;
        if (kid is not null)
        {
            var m = list.Where(x => x.Kid == kid).ToList();
            // A single key configured without a kid serves any token (the kid header is a hint, not a selector).
            if (m.Count == 0 && list.Count == 1 && list[0].Kid is null) m = list;
            if (m.Count != 1) throw new JwtException("unknown_kid", "no key for kid");
            key = m[0];
        }
        else
        {
            if (list.Count != 1) throw new JwtException("unknown_kid", "kid required when several keys are configured");
            key = list[0];
        }
        var want = alg switch { "HS256" => JwtKeyKind.Oct, "RS256" => JwtKeyKind.Rsa, "EdDSA" => JwtKeyKind.Ed25519, _ => JwtKeyKind.EcP256 };
        if (key.Kind != want) throw new JwtException("alg_key_mismatch", "key type does not fit alg");

        var sig = Enc.FromB64Url(parts[2]) ?? throw new JwtException("malformed", "bad signature encoding");
        var input = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
        if (!CheckSignature(alg, key, input, sig)) throw new JwtException("bad_signature", "signature check failed");

        var claims = ParseObject(parts[1], "payload");
        CheckClaims(claims, options);
        return new JwtResult(header, claims);
    }

    public static bool TryVerify(string token, IEnumerable<JwtKey> keys, JwtOptions options, out JwtResult? result)
    {
        try { result = Verify(token, keys, options); return true; }
        catch (JwtException) { result = null; return false; }
    }

    private static void ValidateOptions(JwtOptions o)
    {
        if (o.Algorithms is null || o.Algorithms.Count == 0) throw new ArgumentException("an algorithm allowlist is required");
        foreach (var a in o.Algorithms)
        {
            if (a.Equals("none", StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("alg none can never be allowed");
            if (!Supported.Contains(a)) throw new ArgumentException("unsupported alg " + a);
        }
        if (o.LeewaySeconds is < 0 or > 60) throw new ArgumentException("leeway must be 0..60 seconds");
    }

    private static JsonObject ParseObject(string seg, string what)
    {
        var raw = Enc.FromB64Url(seg) ?? throw new JwtException("malformed", what + " is not base64url");
        try
        {
            var node = JsonNode.Parse(Enc.Utf8.GetString(raw), null, DocOpts);
            var obj = node as JsonObject ?? throw new JwtException("malformed", what + " is not a JSON object");
            _ = obj.Count; // JsonObject materialises lazily; force it here so duplicate keys fail inside this try
            foreach (var _ in obj) { }
            return obj;
        }
        catch (Exception e) when (e is JsonException or ArgumentException or DecoderFallbackException)
        {
            throw new JwtException("malformed", what + " is not valid JSON");
        }
    }

    private static bool CheckSignature(string alg, JwtKey key, byte[] input, byte[] sig)
    {
        switch (alg)
        {
            case "HS256":
                return CryptographicOperations.FixedTimeEquals(HMACSHA256.HashData(key.Secret!, input), sig);
            case "RS256":
                try { return key.Rsa!.VerifyData(input, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1); }
                catch (CryptographicException) { return false; }
            case "EdDSA":
                return Ed25519.Verify(key.EdPublic!, input, sig);
            default:
                if (sig.Length != 64) return false;
                try { return key.Ec!.VerifyData(input, sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation); }
                catch (CryptographicException) { return false; }
        }
    }

    private static double? Num(JsonNode? n)
    {
        if (n is JsonValue v)
        {
            if (v.TryGetValue<double>(out var d) && !double.IsNaN(d) && !double.IsInfinity(d)) return d;
        }
        return null;
    }

    private static void CheckClaims(JsonObject c, JwtOptions o)
    {
        var now = (o.Clock?.Invoke() ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        var leeway = o.LeewaySeconds;
        if (c.ContainsKey("exp"))
        {
            var exp = Num(c["exp"]) ?? throw new JwtException("bad_claim", "exp must be a number");
            if (now - leeway >= exp) throw new JwtException("expired", "token expired");
        }
        else if (o.RequireExp) throw new JwtException("missing_exp", "exp is required");
        if (c.ContainsKey("nbf"))
        {
            var nbf = Num(c["nbf"]) ?? throw new JwtException("bad_claim", "nbf must be a number");
            if (now + leeway < nbf) throw new JwtException("not_yet_valid", "token not valid yet");
        }
        if (c.ContainsKey("iat"))
        {
            var iat = Num(c["iat"]) ?? throw new JwtException("bad_claim", "iat must be a number");
            if (iat > now + leeway) throw new JwtException("iat_future", "token issued in the future");
        }
        if (o.MaxAge is { } max)
        {
            var iat = Num(c["iat"]) ?? throw new JwtException("missing_iat", "iat required when max_age is set");
            if (now - iat > max.TotalSeconds + leeway) throw new JwtException("too_old", "token older than max_age");
        }
        if (o.Issuer is not null)
        {
            if (!(c["iss"] is JsonValue iv && iv.TryGetValue<string>(out var iss) && iss == o.Issuer))
                throw new JwtException("bad_issuer", "issuer mismatch");
        }
        if (o.Audience is { Count: > 0 })
        {
            var got = new List<string>();
            if (c["aud"] is JsonValue av && av.TryGetValue<string>(out var s)) got.Add(s);
            else if (c["aud"] is JsonArray arr)
                foreach (var x in arr) if (x is JsonValue xv && xv.TryGetValue<string>(out var xs)) got.Add(xs);
            if (!got.Any(g => o.Audience.Contains(g, StringComparer.Ordinal))) throw new JwtException("bad_audience", "audience mismatch");
        }
    }

    /// <summary>Signs claims with HS256, RS256 or ES256. The alg follows the key type.</summary>
    public static string Sign(JsonObject claims, JwtKey key)
    {
        ArgumentNullException.ThrowIfNull(claims);
        ArgumentNullException.ThrowIfNull(key);
        if (key.Kind == JwtKeyKind.Ed25519) throw new ArgumentException("Ed25519 keys are verify-only");
        var alg = key.Kind switch { JwtKeyKind.Oct => "HS256", JwtKeyKind.Rsa => "RS256", _ => "ES256" };
        var header = new JsonObject { ["alg"] = alg, ["typ"] = "JWT" };
        if (key.Kid is not null) header["kid"] = key.Kid;
        var input = Enc.B64Url(Encoding.UTF8.GetBytes(header.ToJsonString())) + "." + Enc.B64Url(Encoding.UTF8.GetBytes(claims.ToJsonString()));
        var data = Encoding.ASCII.GetBytes(input);
        byte[] sig = key.Kind switch
        {
            JwtKeyKind.Oct => HMACSHA256.HashData(key.Secret!, data),
            JwtKeyKind.Rsa => key.Rsa!.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            _ => key.Ec!.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
        };
        return input + "." + Enc.B64Url(sig);
    }
}
