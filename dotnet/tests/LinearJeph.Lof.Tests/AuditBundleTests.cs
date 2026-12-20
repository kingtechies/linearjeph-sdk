using System.Net;
using System.Text.Json.Nodes;
using LinearJeph.Lof;
using Xunit;

namespace LinearJeph.Lof.Tests;

public class AuditTests
{
    // Computed independently with Python (sha256 over prev + "\n" + json.dumps(sort_keys, separators, ensure_ascii=False)).
    private const string Chain = """
    [{"seq":1,"at":"2026-12-20T10:00:00Z","actor":"alice","action":"login","target":"user:1","data":{"ip":"1.2.3.4"},"prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","hash":"9dd2314316966be78d0f7a9d1ff2bc54d86403d8006e71a3d793624af0ec1daf"},
     {"seq":2,"at":"2026-12-20T10:05:00Z","actor":"bob","action":"limit_change","target":"acct:7","data":{"from":100,"to":200,"note":"é"},"prev_hash":"9dd2314316966be78d0f7a9d1ff2bc54d86403d8006e71a3d793624af0ec1daf","hash":"6487296a568474b016b8cb201f8601136d057bb5b15b0dcc6649e780d514918b"},
     {"seq":3,"at":"2026-12-20T10:06:00Z","actor":"alice","action":"logout","target":"user:1","data":{},"prev_hash":"6487296a568474b016b8cb201f8601136d057bb5b15b0dcc6649e780d514918b","hash":"80db6a1339cb3a8ae6f3ab45edf646ddb201ee831673213b3619c1d65bae006f"}]
    """;

    private static JsonArray Events() => (JsonArray)JsonNode.Parse(Chain)!;

    [Fact] public void ThreeEventChainVerifies()
    {
        var r = AuditChain.VerifyChain(Events().Select(x => x!));
        Assert.True(r.Ok); Assert.Equal(3, r.HeadSeq); Assert.Equal("80db6a1339cb3a8ae6f3ab45edf646ddb201ee831673213b3619c1d65bae006f", r.HeadHash);
    }
    [Fact] public void TamperedDataDetected()
    {
        var ev = Events(); ev[1]!["data"]!["to"] = 999;
        var r = AuditChain.VerifyChain(ev.Select(x => x!));
        Assert.False(r.Ok); Assert.Equal(2, r.FirstBadSeq);
    }
    [Fact] public void DeletedEventDetected()
    {
        var ev = Events(); ev.RemoveAt(1);
        var r = AuditChain.VerifyChain(ev.Select(x => x!));
        Assert.False(r.Ok); Assert.Equal(3, r.FirstBadSeq);
    }
    [Fact] public void ReorderedEventDetected()
    {
        var l = Events().Select(x => x!.DeepClone()).ToList(); (l[0], l[1]) = (l[1], l[0]);
        Assert.False(AuditChain.VerifyChain(l).Ok);
    }
    [Fact] public void PartialExportFromMiddleVerifies() => Assert.True(AuditChain.VerifyChain(Events().Skip(1).Select(x => x!)).Ok);
    [Fact] public void PinnedAnchorMismatchFails() => Assert.False(AuditChain.VerifyChain(Events().Skip(1).Select(x => x!), new string('1', 64)).Ok);
    [Fact] public void FirstEventNeedsGenesis() { var ev = Events(); ev[0]!["prev_hash"] = new string('1', 64); Assert.False(AuditChain.VerifyChain(ev.Select(x => x!)).Ok); }
    [Fact] public void FloatInDataIsNotVerifiable() { var ev = Events(); ev[0]!["data"]!["x"] = 1.5; Assert.False(AuditChain.VerifyChain(ev.Select(x => x!)).Ok); }
    [Fact] public void CanonicalJsonSortsAndEscapes() =>
        Assert.Equal("{\"a\":[1,true,null],\"b\":\"q\\\"\\n\\u0001é\"}", CanonicalJson.Serialize(JsonNode.Parse("{\"b\":\"q\\\"\\n\\u0001é\",\"a\":[1,true,null]}")));
}

public class BundleTests
{
    private const string Key = "lofbk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    // Signature computed independently with Python hmac over canonical JSON (sorted keys, no spaces, ensure_ascii=False).
    private const string BundleJson = """
    {"version":3,"issued_at":1766232000,"routes":[
      {"id":"r1","pattern":"/api/transfers/*","methods":["POST"],"rules":{"block_tor":true,"rate":{"per_ip":5,"window_s":60},"country_deny":["KP"],"waf":"block","assess_event":"transfer"}},
      {"id":"r2","pattern":"/admin/**","methods":[],"rules":{"ip_allow":["10.0.0.0/8"],"ai_agents":"block"}}],
     "bans":[{"kind":"cidr","value":"198.51.100.0/24","action":"block","expires_at":null}],
     "intel":{"tor_cidrs":["203.0.113.0/24"],"datacenter_cidrs":["192.0.2.0/24"]},"note":"naïve é",
     "signature":"a5ecec5c0e73f323b187580eedb23da4adb0efa66ad7c6de6ed9d046ea78951d"}
    """;

    private static JsonObject Bundle() => (JsonObject)JsonNode.Parse(BundleJson)!;
    private static BundleEvaluator Ev(JsonObject? b = null) => new(b ?? Bundle());
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_766_232_000);

    [Fact] public void SignatureVerifiesAgainstPython() => Assert.True(PolicyBundle.Verify(Bundle(), Key));
    [Fact] public void SignatureFailsWithWrongKey() => Assert.False(PolicyBundle.Verify(Bundle(), "lofbk_" + new string('B', 43)));
    [Fact] public void SignatureFailsWhenTampered() { var b = Bundle(); b["version"] = 4; Assert.False(PolicyBundle.Verify(b, Key)); }
    [Fact] public void SignatureFailsWhenRuleLoosened() { var b = Bundle(); b["routes"]![0]!["rules"]!["waf"] = "off"; Assert.False(PolicyBundle.Verify(b, Key)); }
    [Fact] public void SignatureFailsWithoutSignature() { var b = Bundle(); b.Remove("signature"); Assert.False(PolicyBundle.Verify(b, Key)); }
    [Fact] public void KeyMustHavePrefix() => Assert.False(PolicyBundle.Verify(Bundle(), "nope"));
    [Fact] public void FloatsRefusedInCanonical() { var b = Bundle(); b["x"] = 1.5; Assert.Throws<ArgumentException>(() => PolicyBundle.Sign(b, Key)); }
    [Fact] public void ParseVerifiedThrowsOnMismatch() => Assert.Equal("bad_bundle", Assert.Throws<LofException>(() => PolicyBundle.ParseVerified(BundleJson.Replace("\"version\":3", "\"version\":9"), Key)).Code);
    [Fact] public void ParseVerifiedAcceptsGood() => Assert.Equal(3, Ev(PolicyBundle.ParseVerified(BundleJson, Key)).Version);

    [Theory]
    [InlineData("/api/transfers/123", true)]
    [InlineData("/api/transfers", false)]
    [InlineData("/api/transfers/1/x", false)]
    [InlineData("/admin", true)]
    [InlineData("/admin/a/b/c", true)]
    [InlineData("/other", false)]
    public void RouteMatching(string path, bool matches) => Assert.Equal(matches, Ev().MatchRoute(path.StartsWith("/admin") ? "GET" : "POST", path) is not null);
    [Fact] public void MethodMustMatch() => Assert.Null(Ev().MatchRoute("GET", "/api/transfers/1"));
    [Fact] public void FirstMatchingRouteWins()
    {
        var b = (JsonObject)JsonNode.Parse("""{"routes":[{"id":"a","pattern":"/x/*","rules":{}},{"id":"b","pattern":"/x/**","rules":{}}]}""")!;
        Assert.Equal("a", Ev(b).MatchRoute("GET", "/x/1")!["id"]!.GetValue<string>());
    }
    [Theory, InlineData("*", "abc", true), InlineData("ab*", "abc", true), InlineData("*c", "abc", true), InlineData("a*c", "abc", true), InlineData("a*d", "abc", false)]
    public void SegmentGlob(string pat, string seg, bool ok) => Assert.Equal(ok, Cidr.GlobMatch("/" + pat, "/" + seg));

    [Theory, InlineData("10.1.2.3", "10.0.0.0/8", true), InlineData("11.1.2.3", "10.0.0.0/8", false), InlineData("2001:db8::5", "2001:db8::/32", true),
     InlineData("1.2.3.4", "1.2.3.4", true), InlineData("1.2.3.6", "1.2.3.4/31", false), InlineData("1.2.3.5", "1.2.3.4/31", true), InlineData("1.2.3.4", "garbage", false), InlineData("1.2.3.4", "1.2.3.0/33", false)]
    public void CidrMatching(string ip, string cidr, bool ok) => Assert.Equal(ok, Cidr.Matches(cidr, IPAddress.Parse(ip)));

    private static BundleRequest R(string path = "/api/transfers/1", string ip = "8.8.8.8", string method = "POST") =>
        new() { Method = method, Path = path, Ip = ip, Now = Now };

    [Fact] public void BanBlocksCidr() { var d = Ev().Evaluate(R(ip: "198.51.100.9")); Assert.Equal(GuardAction.Block, d.Action); Assert.Equal(403, d.StatusCode); Assert.StartsWith("req_", d.RequestId); }
    [Fact] public void ExpiredBanIgnored()
    {
        var b = Bundle(); b["bans"]![0]!["expires_at"] = 1_766_000_000;
        var dd = Ev(b).Evaluate(R(ip: "198.51.100.9")); Assert.True(dd.Action == GuardAction.Allow, dd.Reason);
    }
    [Fact] public void TorBlocked() => Assert.Equal("tor", Ev().Evaluate(R(ip: "203.0.113.4")).Reason);
    [Fact] public void CountryDenied() => Assert.Equal("country_deny", Ev().Evaluate(new BundleRequest { Method = "POST", Path = "/api/transfers/1", Ip = "8.8.8.8", Country = "kp", Now = Now }).Reason);
    [Fact] public void AllowReturnsAssessEvent() { var d = Ev().Evaluate(R()); Assert.Equal(GuardAction.Allow, d.Action); Assert.Equal("transfer", d.AssessEvent); }
    [Fact] public void RateLimitKicksIn()
    {
        var ev = Ev(); BundleDecision d = null!;
        for (var i = 0; i < 6; i++) d = ev.Evaluate(R());
        Assert.Equal(GuardAction.RateLimited, d.Action); Assert.Equal(429, d.StatusCode); Assert.Equal(60, d.RetryAfterSeconds);
    }
    [Fact] public void RateLimitIsPerIp() { var ev = Ev(); for (var i = 0; i < 6; i++) ev.Evaluate(R()); Assert.Equal(GuardAction.Allow, ev.Evaluate(R(ip: "9.9.9.9")).Action); }
    [Fact] public void WafBlocksOnRoute() => Assert.Equal("waf_block", Ev().Evaluate(new BundleRequest { Method = "POST", Path = "/api/transfers/1", Ip = "8.8.8.8", QueryString = "?q=1;DROP TABLE x", Now = Now }).Reason);
    [Fact] public void IpAllowListWinsOverBan()
    {
        var b = (JsonObject)JsonNode.Parse("""{"routes":[{"id":"a","pattern":"/staff/**","rules":{"ip_allow":["198.51.100.0/24"]}}],"allow":[{"kind":"cidr","value":"198.51.100.0/24"}],"bans":[{"kind":"cidr","value":"198.51.100.0/24","action":"block"}]}""")!;
        Assert.Equal(GuardAction.Allow, Ev(b).Evaluate(R("/staff/x", "198.51.100.7", "GET")).Action);
    }
    [Fact] public void IpOutsideAllowListBlocked() => Assert.Equal("ip_not_allowed", Ev().Evaluate(R("/admin/x", "8.8.8.8", "GET")).Reason);
    [Fact] public void AiAgentBlockedOnAdminEvenFromAllowedRange() => Assert.Equal(GuardAction.Block, Ev().Evaluate(new BundleRequest { Method = "GET", Path = "/admin/x", Ip = "10.1.1.1", AgentClass = "ai_agent", Now = Now }).Action);
    [Fact] public void AiAgentBlocked()
    {
        var b = (JsonObject)JsonNode.Parse("""{"routes":[{"id":"a","pattern":"/pay/**","rules":{"ai_agents":"block","bots":"allow_verified"}}]}""")!;
        Assert.Equal("ai_agent_block", Ev(b).Evaluate(new BundleRequest { Path = "/pay/1", Ip = "8.8.8.8", AgentClass = "ai_agent" }).Reason);
        Assert.Equal("bot_block", Ev(b).Evaluate(new BundleRequest { Path = "/pay/1", Ip = "8.8.8.8", AgentClass = "bot" }).Reason);
        Assert.Equal(GuardAction.Allow, Ev(b).Evaluate(new BundleRequest { Path = "/pay/1", Ip = "8.8.8.8", AgentClass = "verified_bot" }).Action);
    }
    [Fact] public void ChallengeRequiredThenPassed()
    {
        var b = (JsonObject)JsonNode.Parse("""{"routes":[{"id":"a","pattern":"/login","rules":{"require_challenge":true}}]}""")!;
        var d = Ev(b).Evaluate(new BundleRequest { Path = "/login", Ip = "8.8.8.8" });
        Assert.Equal(GuardAction.Challenge, d.Action); Assert.Equal(401, d.StatusCode);
        Assert.Equal(GuardAction.Allow, Ev(b).Evaluate(new BundleRequest { Path = "/login", Ip = "8.8.8.8", ChallengePassed = true }).Action);
    }
    [Fact] public void HoursWindow()
    {
        var b = (JsonObject)JsonNode.Parse("""{"routes":[{"id":"a","pattern":"/ops","rules":{"hours":{"tz":"UTC","allow":[["08:00","20:00"]]}}}]}""")!;
        var day = new DateTimeOffset(2026, 12, 21, 10, 0, 0, TimeSpan.Zero); var night = day.AddHours(13);
        Assert.Equal(GuardAction.Allow, Ev(b).Evaluate(new BundleRequest { Path = "/ops", Ip = "8.8.8.8", Now = day }).Action);
        Assert.Equal("outside_hours", Ev(b).Evaluate(new BundleRequest { Path = "/ops", Ip = "8.8.8.8", Now = night }).Reason);
    }
    [Fact] public void BodySizeLimit()
    {
        var b = (JsonObject)JsonNode.Parse("""{"routes":[{"id":"a","pattern":"/up","rules":{"max_body_kb":1}}]}""")!;
        Assert.Equal("body_too_large", Ev(b).Evaluate(new BundleRequest { Path = "/up", Ip = "8.8.8.8", BodyBytes = 2048 }).Reason);
    }
    [Fact] public void StepUpBanChallenges()
    {
        var b = (JsonObject)JsonNode.Parse("""{"routes":[],"bans":[{"kind":"account","value":"cus_1","action":"step_up"}]}""")!;
        var d = Ev(b).Evaluate(new BundleRequest { Path = "/x", Ip = "8.8.8.8", AccountRef = "cus_1" });
        Assert.Equal(GuardAction.Challenge, d.Action); Assert.Equal("ban_step_up", d.Reason);
    }
    [Fact] public void IdentifierBanBlocks()
    {
        var tok = Identifiers.Tokenize("bvn", "22212345678");
        var b = (JsonObject)JsonNode.Parse("{\"routes\":[],\"bans\":[{\"kind\":\"identifier\",\"value\":\"" + tok + "\",\"action\":\"block\"}]}")!;
        Assert.Equal(GuardAction.Block, Ev(b).Evaluate(new BundleRequest { Path = "/x", Ip = "8.8.8.8", IdentifierTokens = new[] { tok } }).Action);
    }
    [Fact] public void NoRouteMeansAllow() => Assert.Equal(GuardAction.Allow, Ev().Evaluate(R("/unknown")).Action);
    [Fact] public void RequestIdsAreUnique() => Assert.NotEqual(Ev().Evaluate(R("/unknown")).RequestId, Ev().Evaluate(R("/unknown")).RequestId);

    [Fact] public async Task CacheServesLastGoodBundleWhenRefreshFails()
    {
        var now = DateTimeOffset.UtcNow; var calls = 0;
        var cache = new BundleCache((etag, ct) => { calls++; if (calls > 1) throw new LofException(503, "x", "down"); return Task.FromResult<(JsonObject?, string?)>((Bundle(), "\"e1\"")); }, Key, TimeSpan.FromSeconds(60), () => now);
        Assert.NotNull(await cache.GetAsync());
        now = now.AddSeconds(61);
        Assert.NotNull(await cache.GetAsync());
        Assert.NotNull(cache.LastError);
        Assert.Equal(2, calls);
    }
    [Fact] public async Task CacheRejectsBadSignature()
    {
        var b = Bundle(); b["version"] = 99;
        var cache = new BundleCache((e, ct) => Task.FromResult<(JsonObject?, string?)>((b, null)), Key);
        Assert.Null(await cache.GetAsync());
        Assert.IsType<LofException>(cache.LastError);
    }
    [Fact] public async Task CacheWithinTtlDoesNotRefetch()
    {
        var now = DateTimeOffset.UtcNow; var calls = 0;
        var cache = new BundleCache((e, ct) => { calls++; return Task.FromResult<(JsonObject?, string?)>((Bundle(), null)); }, Key, TimeSpan.FromSeconds(60), () => now);
        await cache.GetAsync(); now = now.AddSeconds(30); await cache.GetAsync();
        Assert.Equal(1, calls);
    }
}
