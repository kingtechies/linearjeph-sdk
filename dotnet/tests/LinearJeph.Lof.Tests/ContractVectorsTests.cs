using System.Text;
using System.Text.Json.Nodes;
using LinearJeph.Lof;
using Xunit;

namespace LinearJeph.Lof.Tests;

/// <summary>Runs docs/lof/vectors-v2.json and docs/lof/vectors-v2-firewall.json (walks up to the repo's docs/lof).</summary>
public static class ContractDocs
{
    private static JsonObject Load(string name)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var p = Path.Combine(dir.FullName, "docs", "lof", name);
            if (File.Exists(p)) return (JsonObject)JsonNode.Parse(File.ReadAllText(p))!;
            dir = dir.Parent;
        }
        var local = Path.Combine(AppContext.BaseDirectory, "Resources", name);
        if (File.Exists(local)) return (JsonObject)JsonNode.Parse(File.ReadAllText(local))!;
        throw new FileNotFoundException("contract vectors not found: " + name);
    }

    public static readonly JsonObject V2 = Load("vectors-v2.json");
    public static readonly JsonObject Fw = Load("vectors-v2-firewall.json");

    public static IEnumerable<object[]> Indexed(JsonObject doc, params string[] path)
    {
        JsonNode n = doc;
        foreach (var p in path) n = n[p]!;
        var a = (JsonArray)n;
        for (var i = 0; i < a.Count; i++) yield return new object[] { i };
    }

    public static IEnumerable<object[]> FwCases() => Indexed(Fw, "cases");
    public static IEnumerable<object[]> FwGlobs() => Indexed(Fw, "glob_cases");
    public static IEnumerable<object[]> FwSigs() => Indexed(Fw, "signature_cases");
    public static IEnumerable<object[]> Jwts() => Indexed(V2, "jwt", "cases");
    public static IEnumerable<object[]> Canon() => Indexed(V2, "canonical_json");
    public static IEnumerable<object[]> Globs() => Indexed(V2, "glob");
    public static IEnumerable<object[]> Sessions() => Indexed(V2, "session", "cases");
    public static IEnumerable<object[]> Csrfs() => Indexed(V2, "csrf", "cases");
    public static IEnumerable<object[]> Signings() => Indexed(V2, "request_signing", "cases");
}

public class FirewallVectorTests
{
    private static readonly string Key = ContractDocs.Fw["bundle_key"]!.GetValue<string>();
    private static readonly Dictionary<string, BundleEvaluator> Evaluators = BuildEvaluators();

    private static Dictionary<string, BundleEvaluator> BuildEvaluators()
    {
        var d = new Dictionary<string, BundleEvaluator>();
        foreach (var kv in (JsonObject)ContractDocs.Fw["bundles"]!)
        {
            var bundle = (JsonObject)kv.Value!.DeepClone();
            Assert.True(PolicyBundle.Verify(bundle, Key), "bundle signature " + kv.Key);
            d[kv.Key] = new BundleEvaluator(bundle);
        }
        return d;
    }

    [Theory, MemberData(nameof(ContractDocs.FwSigs), MemberType = typeof(ContractDocs))]
    public void SignatureCase(int i)
    {
        var c = ContractDocs.Fw["signature_cases"]![i]!;
        var bundle = (JsonObject)c["bundle"]!.DeepClone();
        Assert.Equal(c["valid"]!.GetValue<bool>(), PolicyBundle.Verify(bundle, c["key"]!.GetValue<string>()));
        if (c["canonical"] is JsonNode can)
        {
            var body = (JsonObject)bundle.DeepClone();
            body.Remove("signature");
            Assert.Equal(can.GetValue<string>(), CanonicalJson.Serialize(body));
        }
    }

    [Theory, MemberData(nameof(ContractDocs.FwGlobs), MemberType = typeof(ContractDocs))]
    public void GlobCase(int i)
    {
        var c = ContractDocs.Fw["glob_cases"]![i]!;
        Assert.Equal(c["match"]!.GetValue<bool>(), Cidr.GlobMatch(c["pattern"]!.GetValue<string>(), c["path"]!.GetValue<string>()));
    }

    private static string? S(JsonNode? n) => n is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
    private static long? L(JsonNode? n) => n is JsonValue v && v.TryGetValue<long>(out var l) ? l : null;

    [Theory, MemberData(nameof(ContractDocs.FwCases), MemberType = typeof(ContractDocs))]
    public void EvaluateCase(int i)
    {
        var c = ContractDocs.Fw["cases"]![i]!;
        var q = c["request"]!;
        var req = new BundleRequest
        {
            Method = S(q["method"]) ?? "GET",
            Path = S(q["path"]) ?? "/",
            Ip = S(q["ip"]) ?? "",
            Country = S(q["country"]),
            Asn = L(q["asn"]),
            UserAgent = S(q["ua"]),
            AccountRef = S(q["account_ref"]),
            DeviceToken = S(q["device_token"]),
            Ja3 = S(q["ja3"]),
            Ja4 = S(q["ja4"]),
            BodyKb = L(q["body_kb"]),
            Now = DateTimeOffset.FromUnixTimeSeconds(L(q["at"]) ?? 0),
            BotVerdict = S(q["bot_verdict"]),
            RateIpCount = L(q["rate_ip_count"]) ?? 0,
            RateAccountCount = L(q["rate_account_count"]) ?? 0,
            WafHit = S(q["waf_hit"]) ?? "",
            ChallengePassed = q["challenge_passed"] is JsonValue cp && cp.TryGetValue<bool>(out var b) && b,
        };
        var d = Evaluators[c["bundle"]!.GetValue<string>()].Evaluate(req);
        var e = c["expect"]!;
        var got = (d.Action switch { GuardAction.Allow => "allow", GuardAction.Challenge => "challenge", GuardAction.RateLimited => "rate_limited", _ => "block" }, d.Rule, d.Reason);
        Assert.Equal((S(e["decision"]), S(e["rule"]), S(e["reason"])), got);
    }
}

public class V2VectorTests
{
    private static JsonObject V => ContractDocs.V2;
    private static byte[] B(string s) => Encoding.UTF8.GetBytes(s);

    [Theory, MemberData(nameof(ContractDocs.Canon), MemberType = typeof(ContractDocs))]
    public void CanonicalJsonCase(int i)
    {
        var c = V["canonical_json"]![i]!;
        Assert.Equal(c["canonical"]!.GetValue<string>(), CanonicalJson.Serialize(c["input"]));
    }

    [Fact]
    public void CanonicalJsonRefusesFloats()
    {
        foreach (var c in (JsonArray)V["canonical_json_invalid"]!)
            Assert.Throws<ArgumentException>(() => CanonicalJson.Serialize(JsonNode.Parse(c!["input_json"]!.GetValue<string>())));
    }

    private static JwtKey[] Keys(JsonNode k)
    {
        switch (k["type"]!.GetValue<string>())
        {
            case "hmac": return new[] { JwtKey.FromSecret(B(k["value"]!.GetValue<string>())) };
            case "hmac_map": return ((JsonObject)k["keys"]!).Select(kv => JwtKey.FromSecret(B(kv.Value!.GetValue<string>()), kv.Key)).ToArray();
            default: return new[] { JwtKey.FromPublicPem(k["pem"]!.GetValue<string>()) };
        }
    }

    [Theory, MemberData(nameof(ContractDocs.Jwts), MemberType = typeof(ContractDocs))]
    public void JwtCase(int i)
    {
        var c = V["jwt"]!["cases"]![i]!;
        var o = c["options"]!;
        var now = o["now"]!.GetValue<long>();
        var opts = new JwtOptions
        {
            Algorithms = o["algorithms"]!.AsArray().Select(x => x!.GetValue<string>()).ToArray(),
            Issuer = o["issuer"]?.GetValue<string>(),
            Audience = o["audience"] is JsonNode a ? new[] { a.GetValue<string>() } : null,
            MaxAge = o["max_age"] is JsonNode m ? TimeSpan.FromSeconds(m.GetValue<long>()) : null,
            LeewaySeconds = o["leeway"]?.GetValue<int>() ?? 0,
            Clock = () => DateTimeOffset.FromUnixTimeSeconds(now),
        };
        var expect = c["expect"]!;
        var token = c["token"]!.GetValue<string>();
        if (expect["ok"]!.GetValue<bool>())
        {
            var r = Jwt.Verify(token, Keys(c["key"]!), opts);
            Assert.Equal(CanonicalJson.Serialize(expect["payload"]), CanonicalJson.Serialize(r.Claims));
        }
        else
        {
            var e = Assert.Throws<JwtException>(() => Jwt.Verify(token, Keys(c["key"]!), opts));
            Assert.Equal(expect["code"]!.GetValue<string>(), e.ContractCode);
        }
    }

    [Theory, MemberData(nameof(ContractDocs.Sessions), MemberType = typeof(ContractDocs))]
    public void SessionCase(int i)
    {
        var s = V["session"]!;
        var secret = B(s["secret"]!.GetValue<string>());
        var c = s["cases"]![i]!;
        if (c["now"] is JsonNode now)
            Assert.Equal(c["token"]!.GetValue<string>(), SessionTokens.Sign(c["value"]!.GetValue<string>(), secret,
                TimeSpan.FromSeconds(c["ttl"]!.GetValue<long>()), DateTimeOffset.FromUnixTimeSeconds(now.GetValue<long>())));
        var got = SessionTokens.VerifyClaims(c["token"]!.GetValue<string>(), secret, DateTimeOffset.FromUnixTimeSeconds(c["verify_at"]!.GetValue<long>()));
        var e = c["expect"]!;
        if (e["ok"]!.GetValue<bool>())
        {
            Assert.NotNull(got);
            Assert.Equal(e["value"]!.GetValue<string>(), got!.Value);
            Assert.Equal(e["iat"]!.GetValue<long>(), got.IssuedAt);
            Assert.Equal(e["exp"]!.GetValue<long>(), got.ExpiresAt);
        }
        else Assert.Null(got);
    }

    [Theory, MemberData(nameof(ContractDocs.Csrfs), MemberType = typeof(ContractDocs))]
    public void CsrfCase(int i)
    {
        var s = V["csrf"]!;
        var secret = B(s["secret"]!.GetValue<string>());
        var c = s["cases"]![i]!;
        Assert.Equal(c["token"]!.GetValue<string>(), Csrf.Issue(c["session_id"]!.GetValue<string>(), secret, c["nonce"]!.GetValue<string>()));
        Assert.Equal(c["valid"]!.GetValue<bool>(), Csrf.Verify(c["verify_session_id"]!.GetValue<string>(), secret, c["token"]!.GetValue<string>()));
    }

    [Theory, MemberData(nameof(ContractDocs.Signings), MemberType = typeof(ContractDocs))]
    public void RequestSigningCase(int i)
    {
        var s = V["request_signing"]!;
        var secret = B(s["secret"]!.GetValue<string>());
        var c = s["cases"]![i]!;
        var body = B(c["body"]!.GetValue<string>());
        var method = c["method"]!.GetValue<string>();
        var path = c["path"]!.GetValue<string>();
        var valid = c["valid"]!.GetValue<bool>();
        if (valid) Assert.Equal(c["header"]!.GetValue<string>(), RequestSigning.Sign(secret, method, path, body, c["t"]!.GetValue<long>()).Header);
        Assert.Equal(valid, RequestSigning.VerifyHeader(secret, method, path, body, c["header"]!.GetValue<string>(), c["verify_at"]!.GetValue<long>()));
    }

    [Fact]
    public void BundleVector()
    {
        var b = V["bundle"]!;
        var key = b["key"]!.GetValue<string>();
        var bundle = (JsonObject)b["bundle"]!.DeepClone();
        Assert.True(PolicyBundle.Verify(bundle, key));
        var body = (JsonObject)bundle.DeepClone();
        body.Remove("signature");
        Assert.Equal(b["canonical"]!.GetValue<string>(), CanonicalJson.Serialize(body));
        Assert.Equal(bundle["signature"]!.GetValue<string>(), PolicyBundle.Sign(bundle, key));
        Assert.Equal(b["tampered_valid"]!.GetValue<bool>(), PolicyBundle.Verify(Tamper(bundle), key));
    }

    private static JsonObject Tamper(JsonObject b) { var t = (JsonObject)b.DeepClone(); t["version"] = 43; return t; }

    [Fact]
    public void AuditChainVectors()
    {
        var a = V["audit_chain"]!;
        var events = a["events"]!.AsArray().Select(x => x!).ToList();
        var ok = AuditChain.VerifyChain(events);
        Assert.True(ok.Ok);
        Assert.Equal(a["head_hash"]!.GetValue<string>(), ok.HeadHash);
        var bad = AuditChain.VerifyChain(a["tampered_events"]!.AsArray().Select(x => x!).ToList());
        Assert.False(bad.Ok);
        Assert.Equal(a["tampered_first_bad_seq"]!.GetValue<long>(), bad.FirstBadSeq);
        var gap = AuditChain.VerifyChain(a["gap_events"]!.AsArray().Select(x => x!).ToList());
        Assert.False(gap.Ok);
        Assert.Equal(a["gap_first_bad_seq"]!.GetValue<long>(), gap.FirstBadSeq);
    }

    [Theory, MemberData(nameof(ContractDocs.Globs), MemberType = typeof(ContractDocs))]
    public void GlobCase(int i)
    {
        var c = V["glob"]![i]!;
        Assert.Equal(c["match"]!.GetValue<bool>(), Cidr.GlobMatch(c["pattern"]!.GetValue<string>(), c["path"]!.GetValue<string>()));
    }
}
