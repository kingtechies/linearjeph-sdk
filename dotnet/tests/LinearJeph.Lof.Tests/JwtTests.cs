using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using LinearJeph.Lof;
using Xunit;

namespace LinearJeph.Lof.Tests;

public class JwtTests
{
    private static readonly byte[] Secret = Encoding.ASCII.GetBytes("0123456789abcdef0123456789abcdef");
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_766_232_000);
    private static JwtOptions Opts(params string[] algs) => new() { Algorithms = algs, Clock = () => Now };
    private static JsonObject Claims(long exp = 1_766_232_600) => new() { ["sub"] = "u1", ["exp"] = exp, ["iat"] = 1_766_232_000 };
    private static string B64(string s) => Enc64(Encoding.UTF8.GetBytes(s));
    private static string Enc64(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string Forge(string headerJson, string payloadJson, byte[] hmacKey) =>
        B64(headerJson) + "." + B64(payloadJson) + "." + Enc64(HMACSHA256.HashData(hmacKey, Encoding.ASCII.GetBytes(B64(headerJson) + "." + B64(payloadJson))));

    [Fact] public void Hs256RoundTrip()
    {
        var k = JwtKey.FromSecret(Secret);
        var r = Jwt.Verify(Jwt.Sign(Claims(), k), new[] { k }, Opts("HS256"));
        Assert.Equal("u1", r.Claims["sub"]!.GetValue<string>());
        Assert.Equal("HS256", r.Header["alg"]!.GetValue<string>());
    }
    [Fact] public void Rs256RoundTrip() { using var rsa = RSA.Create(2048); var k = JwtKey.FromRsa(rsa); Assert.NotNull(Jwt.Verify(Jwt.Sign(Claims(), k), new[] { k }, Opts("RS256"))); }
    [Fact] public void Es256RoundTrip() { using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256); var k = JwtKey.FromEcdsa(ec); Assert.NotNull(Jwt.Verify(Jwt.Sign(Claims(), k), new[] { k }, Opts("ES256"))); }
    [Fact] public void Es256WrongKeyFails() { using var a = ECDsa.Create(ECCurve.NamedCurves.nistP256); using var b = ECDsa.Create(ECCurve.NamedCurves.nistP256); var t = Jwt.Sign(Claims(), JwtKey.FromEcdsa(a)); Assert.Equal("bad_signature", Assert.Throws<JwtException>(() => Jwt.Verify(t, new[] { JwtKey.FromEcdsa(b) }, Opts("ES256"))).Code); }
    [Fact] public void Es256P384Refused() { using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP384); Assert.Throws<ArgumentException>(() => JwtKey.FromEcdsa(ec)); }
    [Fact] public void Rsa1024Refused() { using var rsa = RSA.Create(1024); Assert.Throws<ArgumentException>(() => JwtKey.FromRsa(rsa)); }
    [Fact] public void ShortHmacSecretRefused() => Assert.Throws<ArgumentException>(() => JwtKey.FromSecret(new byte[16]));

    [Fact] public void AlgNoneRejected()
    {
        var t = B64("{\"alg\":\"none\"}") + "." + B64("{\"exp\":1766232600}") + ".";
        var e = Assert.Throws<JwtException>(() => Jwt.Verify(t, new[] { JwtKey.FromSecret(Secret) }, Opts("HS256")));
        Assert.Equal("bad_alg", e.Code);
    }
    [Theory, InlineData("None"), InlineData("NONE"), InlineData("nOnE")]
    public void AlgNoneAnyCaseRejected(string alg)
    {
        var t = B64("{\"alg\":\"" + alg + "\"}") + "." + B64("{\"exp\":1766232600}") + ".";
        Assert.Equal("bad_alg", Assert.Throws<JwtException>(() => Jwt.Verify(t, new[] { JwtKey.FromSecret(Secret) }, Opts("HS256"))).Code);
    }
    [Fact] public void NoneInAllowlistIsConfigError() => Assert.Throws<ArgumentException>(() => Jwt.Verify("a.b.c", new[] { JwtKey.FromSecret(Secret) }, Opts("none")));
    [Fact] public void EmptyAllowlistIsConfigError() => Assert.Throws<ArgumentException>(() => Jwt.Verify("a.b.c", new[] { JwtKey.FromSecret(Secret) }, Opts()));
    [Fact] public void EdDsaMalformedRejected() => Assert.Throws<JwtException>(() => Jwt.Verify("a.b.c", new[] { JwtKey.FromSecret(Secret) }, Opts("EdDSA")));
    [Fact] public void AlgNotInAllowlistRejected()
    {
        var k = JwtKey.FromSecret(Secret);
        using var rsa = RSA.Create(2048);
        var t = Jwt.Sign(Claims(), k);
        Assert.Equal("bad_alg", Assert.Throws<JwtException>(() => Jwt.Verify(t, new[] { JwtKey.FromRsa(rsa) }, Opts("RS256"))).Code);
    }
    [Fact] public void AlgKeyConfusionHsSignedWithRsaPublicBytes()
    {
        // Classic attack: sign HS256 using the RSA public key bytes as the HMAC secret; verifier only holds an RSA key.
        using var rsa = RSA.Create(2048);
        var pub = rsa.ExportSubjectPublicKeyInfo();
        var forged = Forge("{\"alg\":\"HS256\"}", "{\"exp\":1766232600}", pub);
        var e = Assert.Throws<JwtException>(() => Jwt.Verify(forged, new[] { JwtKey.FromRsa(rsa) }, Opts("HS256", "RS256")));
        Assert.Equal("alg_key_mismatch", e.Code);
    }
    [Fact] public void AlgKeyConfusionRsTokenWithHmacKey()
    {
        using var rsa = RSA.Create(2048);
        var t = Jwt.Sign(Claims(), JwtKey.FromRsa(rsa));
        Assert.Equal("alg_key_mismatch", Assert.Throws<JwtException>(() => Jwt.Verify(t, new[] { JwtKey.FromSecret(Secret) }, Opts("HS256", "RS256"))).Code);
    }
    [Fact] public void CritHeaderRejected() =>
        Assert.Equal("crit", Assert.Throws<JwtException>(() => Jwt.Verify(Forge("{\"alg\":\"HS256\",\"crit\":[\"exp\"]}", "{\"exp\":1766232600}", Secret), new[] { JwtKey.FromSecret(Secret) }, Opts("HS256"))).Code);
    [Theory, InlineData("jku"), InlineData("jwk"), InlineData("x5u")]
    public void EmbeddedKeyHeadersRejected(string h) =>
        Assert.Equal("bad_header", Assert.Throws<JwtException>(() => Jwt.Verify(Forge("{\"alg\":\"HS256\",\"" + h + "\":\"x\"}", "{\"exp\":1766232600}", Secret), new[] { JwtKey.FromSecret(Secret) }, Opts("HS256"))).Code);
    [Fact] public void OversizedTokenRejected() =>
        Assert.Equal("too_large", Assert.Throws<JwtException>(() => Jwt.Verify(new string('a', 9000), new[] { JwtKey.FromSecret(Secret) }, Opts("HS256"))).Code);
    [Fact] public void TamperedPayloadRejected()
    {
        var k = JwtKey.FromSecret(Secret);
        var p = Jwt.Sign(Claims(), k).Split('.');
        var evil = p[0] + "." + B64("{\"sub\":\"admin\",\"exp\":1766232600}") + "." + p[2];
        Assert.Equal("bad_signature", Assert.Throws<JwtException>(() => Jwt.Verify(evil, new[] { k }, Opts("HS256"))).Code);
    }
    [Fact] public void MalformedRejected() => Assert.Equal("malformed", Assert.Throws<JwtException>(() => Jwt.Verify("a.b", new[] { JwtKey.FromSecret(Secret) }, Opts("HS256"))).Code);
    [Fact] public void NonBase64Rejected() => Assert.Equal("malformed", Assert.Throws<JwtException>(() => Jwt.Verify("a+b.c.d", new[] { JwtKey.FromSecret(Secret) }, Opts("HS256"))).Code);
    [Fact] public void ExpiredRejected() { var k = JwtKey.FromSecret(Secret); Assert.Equal("expired", Assert.Throws<JwtException>(() => Jwt.Verify(Jwt.Sign(Claims(1_766_231_000), k), new[] { k }, Opts("HS256"))).Code); }
    [Fact] public void LeewayAllowsSmallSkew() { var k = JwtKey.FromSecret(Secret); var o = new JwtOptions { Algorithms = new[] { "HS256" }, Clock = () => Now, LeewaySeconds = 30 }; Assert.NotNull(Jwt.Verify(Jwt.Sign(Claims(1_766_231_980), k), new[] { k }, o)); }
    [Fact] public void LeewayAbove60IsConfigError() { var k = JwtKey.FromSecret(Secret); Assert.Throws<ArgumentException>(() => Jwt.Verify("a.b.c", new[] { k }, new JwtOptions { Algorithms = new[] { "HS256" }, LeewaySeconds = 61 })); }
    [Fact] public void MissingExpRejected() { var k = JwtKey.FromSecret(Secret); Assert.Equal("missing_exp", Assert.Throws<JwtException>(() => Jwt.Verify(Jwt.Sign(new JsonObject { ["sub"] = "a" }, k), new[] { k }, Opts("HS256"))).Code); }
    [Fact] public void NbfInFutureRejected() { var k = JwtKey.FromSecret(Secret); var c = Claims(); c["nbf"] = 1_766_232_300; Assert.Equal("not_yet_valid", Assert.Throws<JwtException>(() => Jwt.Verify(Jwt.Sign(c, k), new[] { k }, Opts("HS256"))).Code); }
    [Fact] public void IssuerMismatchRejected() { var k = JwtKey.FromSecret(Secret); var c = Claims(); c["iss"] = "evil"; var o = new JwtOptions { Algorithms = new[] { "HS256" }, Issuer = "good", Clock = () => Now }; Assert.Equal("bad_issuer", Assert.Throws<JwtException>(() => Jwt.Verify(Jwt.Sign(c, k), new[] { k }, o)).Code); }
    [Fact] public void AudienceArrayAccepted() { var k = JwtKey.FromSecret(Secret); var c = Claims(); c["aud"] = new JsonArray("x", "api"); var o = new JwtOptions { Algorithms = new[] { "HS256" }, Audience = new[] { "api" }, Clock = () => Now }; Assert.NotNull(Jwt.Verify(Jwt.Sign(c, k), new[] { k }, o)); }
    [Fact] public void AudienceMismatchRejected() { var k = JwtKey.FromSecret(Secret); var c = Claims(); c["aud"] = "other"; var o = new JwtOptions { Algorithms = new[] { "HS256" }, Audience = new[] { "api" }, Clock = () => Now }; Assert.Equal("bad_audience", Assert.Throws<JwtException>(() => Jwt.Verify(Jwt.Sign(c, k), new[] { k }, o)).Code); }
    [Fact] public void MaxAgeEnforced() { var k = JwtKey.FromSecret(Secret); var c = Claims(1_766_999_999); c["iat"] = 1_766_230_000; var o = new JwtOptions { Algorithms = new[] { "HS256" }, MaxAge = TimeSpan.FromMinutes(5), Clock = () => Now }; Assert.Equal("too_old", Assert.Throws<JwtException>(() => Jwt.Verify(Jwt.Sign(c, k), new[] { k }, o)).Code); }
    [Fact] public void MaxAgeNeedsIat() { var k = JwtKey.FromSecret(Secret); var o = new JwtOptions { Algorithms = new[] { "HS256" }, MaxAge = TimeSpan.FromMinutes(5), Clock = () => Now }; Assert.Equal("missing_iat", Assert.Throws<JwtException>(() => Jwt.Verify(Jwt.Sign(new JsonObject { ["exp"] = 1_766_232_600 }, k), new[] { k }, o)).Code); }
    [Fact] public void KidRotationPicksRightKey()
    {
        var k1 = JwtKey.FromSecret(Encoding.ASCII.GetBytes("11111111111111111111111111111111"), "k1");
        var k2 = JwtKey.FromSecret(Encoding.ASCII.GetBytes("22222222222222222222222222222222"), "k2");
        Assert.NotNull(Jwt.Verify(Jwt.Sign(Claims(), k1), new[] { k1, k2 }, Opts("HS256")));
        Assert.NotNull(Jwt.Verify(Jwt.Sign(Claims(), k2), new[] { k1, k2 }, Opts("HS256")));
    }
    [Fact] public void UnknownKidRejected()
    {
        var k1 = JwtKey.FromSecret(Encoding.ASCII.GetBytes("11111111111111111111111111111111"), "k1");
        var k9 = JwtKey.FromSecret(Encoding.ASCII.GetBytes("99999999999999999999999999999999"), "k9");
        Assert.Equal("unknown_kid", Assert.Throws<JwtException>(() => Jwt.Verify(Jwt.Sign(Claims(), k9), new[] { k1 }, Opts("HS256"))).Code);
    }
    [Fact] public void MissingKidWithManyKeysRejected()
    {
        var k1 = JwtKey.FromSecret(Encoding.ASCII.GetBytes("11111111111111111111111111111111"), "k1");
        var k2 = JwtKey.FromSecret(Encoding.ASCII.GetBytes("22222222222222222222222222222222"), "k2");
        var noKid = Jwt.Sign(Claims(), JwtKey.FromSecret(Encoding.ASCII.GetBytes("11111111111111111111111111111111")));
        Assert.Equal("unknown_kid", Assert.Throws<JwtException>(() => Jwt.Verify(noKid, new[] { k1, k2 }, Opts("HS256"))).Code);
    }
    [Fact] public void TryVerifyFalseOnBadToken() => Assert.False(Jwt.TryVerify("x.y.z", new[] { JwtKey.FromSecret(Secret) }, Opts("HS256"), out _));
    [Fact] public void DuplicateHeaderKeysRejected() =>
        Assert.Equal("malformed", Assert.Throws<JwtException>(() => Jwt.Verify(Forge("{\"alg\":\"HS256\",\"alg\":\"none\"}", "{\"exp\":1766232600}", Secret), new[] { JwtKey.FromSecret(Secret) }, Opts("HS256"))).Code);
}
