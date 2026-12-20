using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using LinearJeph.Lof;
using Xunit;

namespace LinearJeph.Lof.Tests;

public class SessionTests
{
    private static readonly byte[] Secret = Encoding.ASCII.GetBytes("session-secret-session-secret-32");
    private static readonly DateTimeOffset T0 = DateTimeOffset.FromUnixTimeSeconds(1_766_232_000);

    [Fact] public void SignVerify() => Assert.Equal("user:42", SessionTokens.Verify(SessionTokens.Sign("user:42", Secret, TimeSpan.FromMinutes(5), T0), Secret, T0.AddMinutes(1)));
    [Fact] public void UnicodeValue() => Assert.Equal("ñ✓", SessionTokens.Verify(SessionTokens.Sign("ñ✓", Secret, TimeSpan.FromMinutes(5), T0), Secret, T0));
    [Fact] public void Expired() => Assert.Null(SessionTokens.Verify(SessionTokens.Sign("a", Secret, TimeSpan.FromMinutes(5), T0), Secret, T0.AddMinutes(5)));
    [Fact] public void Tampered() { var t = SessionTokens.Sign("a", Secret, TimeSpan.FromMinutes(5), T0).Split('.'); t[1] = Enc("b"); Assert.Null(SessionTokens.Verify(string.Join('.', t), Secret, T0)); }
    [Fact] public void ExtendedExpiryRejected() { var t = SessionTokens.Sign("a", Secret, TimeSpan.FromMinutes(5), T0).Split('.'); t[2] = "9999999999"; Assert.Null(SessionTokens.Verify(string.Join('.', t), Secret, T0)); }
    [Fact] public void WrongSecret() => Assert.Null(SessionTokens.Verify(SessionTokens.Sign("a", Secret, TimeSpan.FromMinutes(5), T0), Encoding.ASCII.GetBytes("another-secret-another-secret-32!"), T0));
    [Fact] public void GarbageReturnsNull() { Assert.Null(SessionTokens.Verify("x", Secret)); Assert.Null(SessionTokens.Verify(null, Secret)); }
    [Fact] public void ShortSecretThrows() => Assert.Throws<ArgumentException>(() => SessionTokens.Sign("a", new byte[8], TimeSpan.FromSeconds(1)));
    private static string Enc(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    [Fact] public void CookieDefaults() { var c = Cookies.Build("sid", "abc", new CookieSettings { MaxAge = TimeSpan.FromHours(1) }); Assert.Contains("Secure", c); Assert.Contains("HttpOnly", c); Assert.Contains("SameSite=Lax", c); Assert.Contains("Max-Age=3600", c); }
    [Fact] public void CookieHostPrefix() => Assert.StartsWith("__Host-sid=", Cookies.Build("sid", "abc", new CookieSettings { HostPrefix = true }));
    [Fact] public void HostPrefixRejectsDomain() => Assert.Throws<ArgumentException>(() => Cookies.Build("sid", "a", new CookieSettings { HostPrefix = true, Domain = "example.ng" }));
    [Fact] public void HostPrefixRejectsInsecure() => Assert.Throws<ArgumentException>(() => Cookies.Build("__Host-sid", "a", new CookieSettings { Secure = false }));
    [Fact] public void SameSiteNoneNeedsSecure() => Assert.Throws<ArgumentException>(() => Cookies.Build("s", "a", new CookieSettings { Secure = false, SameSite = SameSiteMode.None }));
    [Fact] public void CookieValueInjectionRejected() => Assert.Throws<ArgumentException>(() => Cookies.Build("s", "a; Domain=evil"));
    [Fact] public void CookieNameInjectionRejected() => Assert.Throws<ArgumentException>(() => Cookies.Build("s=x", "a"));
    [Fact] public void CookieStrict() => Assert.Contains("SameSite=Strict", Cookies.Build("s", "a", new CookieSettings { SameSite = SameSiteMode.Strict }));
}

public class RefreshTests
{
    [Fact] public void RotateIssuesNewTokenSameFamily()
    {
        var store = new MemoryRefreshStore();
        var t1 = RefreshTokens.Issue("fam1", store);
        var t2 = RefreshTokens.Rotate(t1, store);
        Assert.NotEqual(t1, t2);
        Assert.StartsWith("lofr1.fam1.", t2);
        Assert.NotEmpty(RefreshTokens.Rotate(t2, store));
    }
    [Fact] public void ReuseRevokesFamily()
    {
        var store = new MemoryRefreshStore();
        var t1 = RefreshTokens.Issue("f", store);
        var t2 = RefreshTokens.Rotate(t1, store);
        Assert.Throws<RefreshReuseException>(() => RefreshTokens.Rotate(t1, store));
        Assert.True(store.IsRevoked("f"));
        Assert.Throws<RefreshInvalidException>(() => RefreshTokens.Rotate(t2, store)); // legit holder is cut off too
    }
    [Fact] public void UnknownTokenRejected() => Assert.Throws<RefreshInvalidException>(() => RefreshTokens.Rotate("lofr1.f.zzz", new MemoryRefreshStore()));
    [Fact] public void MalformedRejected() => Assert.Throws<RefreshInvalidException>(() => RefreshTokens.Rotate("garbage", new MemoryRefreshStore()));
    [Fact] public void ExpiredRejected()
    {
        var store = new MemoryRefreshStore(); var now = DateTimeOffset.UtcNow;
        var t = RefreshTokens.Issue("f", store, TimeSpan.FromMinutes(1), now);
        Assert.Throws<RefreshInvalidException>(() => RefreshTokens.Rotate(t, store, null, now.AddMinutes(2)));
    }
    [Fact] public void FamilyWithDotRejected() => Assert.Throws<ArgumentException>(() => RefreshTokens.Issue("a.b", new MemoryRefreshStore()));
    [Fact] public void ConcurrentRotationOnlyOneWins()
    {
        var store = new MemoryRefreshStore(); var t = RefreshTokens.Issue("f", store); var ok = 0; var reuse = 0;
        Parallel.For(0, 8, _ => { try { RefreshTokens.Rotate(t, store); Interlocked.Increment(ref ok); } catch (RefreshReuseException) { Interlocked.Increment(ref reuse); } catch (RefreshInvalidException) { } });
        Assert.Equal(1, ok);
    }
}

public class CsrfNonceSigningTests
{
    private static readonly byte[] Secret = Encoding.ASCII.GetBytes("csrf-secret-csrf-secret-csrf-sec");

    [Fact] public void CsrfRoundTrip() => Assert.True(Csrf.Verify("sess1", Secret, Csrf.Issue("sess1", Secret)));
    [Fact] public void CsrfWrongSession() => Assert.False(Csrf.Verify("sess2", Secret, Csrf.Issue("sess1", Secret)));
    [Fact] public void CsrfTamper() { var t = Csrf.Issue("s", Secret); Assert.False(Csrf.Verify("s", Secret, t[..^2] + "AA")); }
    [Fact] public void CsrfGarbage() { Assert.False(Csrf.Verify("s", Secret, "x")); Assert.False(Csrf.Verify("s", Secret, null)); }
    [Fact] public void CsrfDoubleSubmit() { var t = Csrf.Issue("s", Secret); Assert.True(Csrf.VerifyDoubleSubmit("s", Secret, t, t)); Assert.False(Csrf.VerifyDoubleSubmit("s", Secret, t, Csrf.Issue("s", Secret))); Assert.False(Csrf.VerifyDoubleSubmit("s", Secret, null, t)); }

    [Fact] public void NonceFirstUseOnly() { var s = new MemoryNonceStore(); Assert.True(Nonce.Check(s, "n1", TimeSpan.FromMinutes(1))); Assert.False(Nonce.Check(s, "n1", TimeSpan.FromMinutes(1))); Assert.True(Nonce.Check(s, "n2", TimeSpan.FromMinutes(1))); }
    [Fact] public void NonceExpires() { var now = DateTimeOffset.UtcNow; var s = new MemoryNonceStore(() => now); Assert.True(Nonce.Check(s, "n", TimeSpan.FromSeconds(10))); now = now.AddSeconds(11); Assert.True(Nonce.Check(s, "n", TimeSpan.FromSeconds(10))); }
    [Fact] public void NonceRejectsEmpty() => Assert.False(Nonce.Check(new MemoryNonceStore(), "", TimeSpan.FromSeconds(1)));

    [Fact] public void SigningRoundTrip()
    {
        var body = Encoding.UTF8.GetBytes("{\"a\":1}");
        var s = RequestSigning.Sign(Secret, "post", "/v1/x?y=1", body, 1000);
        Assert.True(RequestSigning.Verify(Secret, "POST", "/v1/x?y=1", body, s.Timestamp, s.Signature, 1100));
        Assert.Single(s.Headers);
        Assert.True(RequestSigning.VerifyHeader(Secret, "POST", "/v1/x?y=1", body, s.Header, 1100));
    }
    [Fact] public void SigningBodyTamper() { var s = RequestSigning.Sign(Secret, "POST", "/p", "a"u8.ToArray(), 1000); Assert.False(RequestSigning.Verify(Secret, "POST", "/p", "b"u8.ToArray(), 1000, s.Signature, 1000)); }
    [Fact] public void SigningPathTamper() { var s = RequestSigning.Sign(Secret, "POST", "/p", "a"u8.ToArray(), 1000); Assert.False(RequestSigning.Verify(Secret, "POST", "/q", "a"u8.ToArray(), 1000, s.Signature, 1000)); }
    [Fact] public void SigningStale() { var s = RequestSigning.Sign(Secret, "GET", "/p", Array.Empty<byte>(), 1000); Assert.False(RequestSigning.Verify(Secret, "GET", "/p", Array.Empty<byte>(), 1000, s.Signature, 1400)); }
    [Fact] public void SigningReplayDetected()
    {
        var store = new MemoryNonceStore(); var s = RequestSigning.Sign(Secret, "GET", "/p", Array.Empty<byte>(), 1000);
        Assert.True(RequestSigning.Verify(Secret, "GET", "/p", Array.Empty<byte>(), 1000, s.Signature, 1000, 300, store));
        Assert.False(RequestSigning.Verify(Secret, "GET", "/p", Array.Empty<byte>(), 1000, s.Signature, 1000, 300, store));
    }
}

public class HeadersWafUrlTests
{
    [Fact] public void SecureHeaders()
    {
        var h = SecurityHeaderBuilder.Secure(new SecurityHeaderOptions { ConnectSrc = new[] { "https://linearjeph.cc" }, HstsPreload = true });
        Assert.Contains("nonce-" + h.CspNonce, h.Headers["Content-Security-Policy"]);
        Assert.Contains("frame-ancestors 'none'", h.Headers["Content-Security-Policy"]);
        Assert.Contains("https://linearjeph.cc", h.Headers["Content-Security-Policy"]);
        Assert.Equal("nosniff", h.Headers["X-Content-Type-Options"]);
        Assert.Contains("includeSubDomains; preload", h.Headers["Strict-Transport-Security"]);
        Assert.NotEqual(h.CspNonce, SecurityHeaderBuilder.Secure().CspNonce);
    }
    [Fact] public void HstsCanBeOff() => Assert.False(SecurityHeaderBuilder.Secure(new SecurityHeaderOptions { Hsts = false }).Headers.ContainsKey("Strict-Transport-Security"));

    [Theory]
    [InlineData("/search", "q=1' UNION SELECT password FROM users--")]
    [InlineData("/x", "id=1; DROP TABLE accounts")]
    [InlineData("/x", "q=<script>alert(1)</script>")]
    [InlineData("/files", "name=../../etc/passwd")]
    [InlineData("/files", "name=%2e%2e%2f%2e%2e%2fetc%2fpasswd")]
    [InlineData("/ping", "host=8.8.8.8;cat /etc/passwd")]
    [InlineData("/x", "q=1 OR SLEEP(5)")]
    public void WafFlagsAttacks(string path, string query)
    {
        var r = new Waf { BlockMode = true }.Inspect(path, query);
        Assert.True(r.Score >= 8, $"score {r.Score}");
        Assert.True(r.Block);
    }
    [Theory]
    [InlineData("/api/transfers", "to=0123456789&amount=1000")]
    [InlineData("/search", "q=union station lagos")]
    [InlineData("/profile", "name=O'Brien")]
    public void WafLeavesBenign(string path, string query) => Assert.False(new Waf { BlockMode = true }.Inspect(path, query).Block);
    [Fact] public void WafReportOnlyDoesNotBlock() { var r = new Waf().Inspect("/", "q=<script>"); Assert.True(r.Score > 0); Assert.False(r.Block); }
    [Fact] public void WafScansJsonBody() => Assert.True(new Waf { BlockMode = true }.Inspect("/x", null, "{\"a\":{\"b\":[\"'; DROP TABLE users\"]}}", 40).Block);
    [Fact] public void WafBodyTooLarge() => Assert.Contains(new Waf { MaxBodyBytes = 10 }.Inspect("/", null, null, 11).Findings, f => f.Rule == "body.too_large");
    [Fact] public void WafDeepJsonFlagged() => Assert.Contains(new Waf { MaxJsonDepth = 3 }.Inspect("/", null, "[[[[[[1]]]]]]", 13).Findings, f => f.Rule == "json.malformed_or_deep");

    private static IPAddress[] Res(params string[] ips) => ips.Select(IPAddress.Parse).ToArray();
    [Fact] public void OutboundAcceptsPublic() => Assert.Single(SafeOutbound.Check("https://api.example.com/hook", _ => Res("93.184.216.34")).Addresses);
    [Theory]
    [InlineData("10.0.0.5"), InlineData("127.0.0.1"), InlineData("169.254.169.254"), InlineData("192.168.1.1"), InlineData("172.16.0.1"),
     InlineData("100.64.0.1"), InlineData("0.0.0.0"), InlineData("::1"), InlineData("fe80::1"), InlineData("fd00::1"), InlineData("::ffff:10.0.0.1"), InlineData("224.0.0.1")]
    public void OutboundRefusesPrivate(string ip) => Assert.Throws<UnsafeUrlException>(() => SafeOutbound.Check("https://evil.example/x", _ => Res(ip)));
    [Fact] public void OutboundRefusesLiteralMetadata() => Assert.Throws<UnsafeUrlException>(() => SafeOutbound.Check("https://169.254.169.254/latest/meta-data"));
    [Fact] public void OutboundRefusesHttp() => Assert.Throws<UnsafeUrlException>(() => SafeOutbound.Check("http://api.example.com/", _ => Res("93.184.216.34")));
    [Fact] public void OutboundRefusesFileScheme() => Assert.Throws<UnsafeUrlException>(() => SafeOutbound.Check("file:///etc/passwd"));
    [Fact] public void OutboundRefusesUserInfo() => Assert.Throws<UnsafeUrlException>(() => SafeOutbound.Check("https://user:pw@api.example.com/", _ => Res("93.184.216.34")));
    [Fact] public void OutboundRefusesLocalhostName() => Assert.Throws<UnsafeUrlException>(() => SafeOutbound.Check("https://localhost/"));
    [Fact] public void OutboundRefusesMixedAnswers() => Assert.Throws<UnsafeUrlException>(() => SafeOutbound.Check("https://rebind.example/", _ => Res("93.184.216.34", "10.1.1.1")));
    [Fact] public void OutboundHttpAllowedWhenAsked() => Assert.NotNull(SafeOutbound.Check("http://api.example.com/", _ => Res("93.184.216.34"), allowHttp: true));

    private static readonly string[] Hosts = { "app.example.ng" };
    [Theory]
    [InlineData("/dashboard", "/dashboard")]
    [InlineData("https://app.example.ng/home", "https://app.example.ng/home")]
    [InlineData("//evil.com", "/")]
    [InlineData("/\\evil.com", "/")]
    [InlineData("https://evil.com", "/")]
    [InlineData("javascript:alert(1)", "/")]
    [InlineData("https://app.example.ng@evil.com/", "/")]
    [InlineData("https://app.example.ng.evil.com/", "/")]
    [InlineData("/ok\r\nSet-Cookie: x=1", "/")]
    [InlineData("", "/")]
    public void RedirectGuard(string target, string expected) => Assert.Equal(expected, SafeRedirect.Check(target, Hosts));
}
