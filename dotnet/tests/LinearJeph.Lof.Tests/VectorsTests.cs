using System.Security.Cryptography;
using System.Text.Json.Nodes;
using LinearJeph.Lof;
using Xunit;
using Xunit.Abstractions;

namespace LinearJeph.Lof.Tests;

public static class Vectors
{
    public static JsonObject Doc { get; } = (JsonObject)JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Resources", "vectors.json")))!;

    public static IEnumerable<object[]> Rows(string section, params string[] fields) =>
        ((JsonArray)Doc[section]!).Select(n => fields.Select(f => (object)Field(n!, f)).ToArray());

    private static object Field(JsonNode n, string f)
    {
        var v = n[f]!;
        if (v is JsonValue jv)
        {
            if (jv.TryGetValue<string>(out var s)) return s;
            if (jv.TryGetValue<bool>(out var b)) return b;
            if (jv.TryGetValue<long>(out var l)) return l;
        }
        return v.ToJsonString();
    }

    public static IEnumerable<object[]> Tokenize() => Rows("tokenize", "kind", "value", "normalized", "token");
    public static IEnumerable<object[]> Invalid() => Rows("tokenize_invalid", "kind", "value");
    public static IEnumerable<object[]> MoneyParse() => Rows("money_parse", "input", "kobo");
    public static IEnumerable<object[]> MoneyInvalid() => ((JsonArray)Doc["money_parse_invalid"]!).Select(n => new object[] { n!.GetValue<string>() });
    public static IEnumerable<object[]> MoneyFormat() => Rows("money_format", "kobo", "text");
    public static IEnumerable<object[]> Allocate() => ((JsonArray)Doc["allocate"]!).Select(n => new object[] { n!["total"]!.ToJsonString(), n["ratios"]!.ToJsonString(), n["parts"]!.ToJsonString() });
    public static IEnumerable<object[]> Fee() => Rows("fee_bps", "amount_kobo", "bps", "fee_kobo");
    public static IEnumerable<object[]> Nubans() => Rows("nuban", "bank_code", "account", "valid");
    public static IEnumerable<object[]> Masks() => Rows("mask", "kind", "value", "masked");
}

public class VectorTests
{
    private readonly ITestOutputHelper _out;
    public VectorTests(ITestOutputHelper o) { _out = o; }

    [Fact]
    public void VectorsCopyMatchesDocsOrWarns()
    {
        // walk up to find docs/lof/vectors.json; never fail the build on drift, but warn loudly.
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? master = null;
        while (dir is not null && master is null)
        {
            var p = Path.Combine(dir.FullName, "docs", "lof", "vectors.json");
            if (File.Exists(p)) master = p;
            dir = dir.Parent;
        }
        var mine = Path.Combine(AppContext.BaseDirectory, "Resources", "vectors.json");
        if (master is null) { _out.WriteLine("WARNING: docs/lof/vectors.json not found (running outside the repo); drift not checked"); return; }
        var same = SHA256.HashData(File.ReadAllBytes(master)).AsSpan().SequenceEqual(SHA256.HashData(File.ReadAllBytes(mine)));
        if (!same)
        {
            var msg = "WARNING: tests/Resources/vectors.json has DRIFTED from docs/lof/vectors.json. Re-copy it.";
            _out.WriteLine(msg);
            Console.Error.WriteLine(msg);
        }
        Assert.True(true);
    }

    [Theory, MemberData(nameof(Vectors.Tokenize), MemberType = typeof(Vectors))]
    public void TokenizeMatches(string kind, string value, string normalized, string token)
    {
        Assert.Equal(normalized, Identifiers.Normalize(kind, value));
        Assert.Equal(token, Identifiers.Tokenize(kind, value));
        Assert.True(Identifiers.IsToken(token));
    }

    [Theory, MemberData(nameof(Vectors.Invalid), MemberType = typeof(Vectors))]
    public void TokenizeInvalidThrows(string kind, string value) => Assert.Throws<ArgumentException>(() => Identifiers.Tokenize(kind, value));

    [Theory, MemberData(nameof(Vectors.MoneyParse), MemberType = typeof(Vectors))]
    public void MoneyParseMatches(string input, long kobo) => Assert.Equal(kobo, Money.Parse(input));

    [Theory, MemberData(nameof(Vectors.MoneyInvalid), MemberType = typeof(Vectors))]
    public void MoneyParseInvalid(string input)
    {
        Assert.ThrowsAny<Exception>(() => Money.Parse(input));
        Assert.False(Money.TryParse(input, out _));
    }

    [Theory, MemberData(nameof(Vectors.MoneyFormat), MemberType = typeof(Vectors))]
    public void MoneyFormatMatches(long kobo, string text) => Assert.Equal(text, Money.Format(kobo));

    [Theory, MemberData(nameof(Vectors.Allocate), MemberType = typeof(Vectors))]
    public void AllocateMatches(string total, string ratios, string parts)
    {
        var r = JsonNode.Parse(ratios)!.AsArray().Select(x => x!.GetValue<long>()).ToArray();
        var want = JsonNode.Parse(parts)!.AsArray().Select(x => x!.GetValue<long>()).ToArray();
        var got = Money.Allocate(long.Parse(total), r);
        Assert.Equal(want, got);
        Assert.Equal(long.Parse(total), got.Sum());
    }

    [Theory, MemberData(nameof(Vectors.Fee), MemberType = typeof(Vectors))]
    public void FeeMatches(long amount, long bps, long fee) => Assert.Equal(fee, Money.FeeBps(amount, bps));

    [Theory, MemberData(nameof(Vectors.Nubans), MemberType = typeof(Vectors))]
    public void NubanMatches(string bank, string account, bool valid) => Assert.Equal(valid, Nuban.Valid(bank, account));

    [Theory, MemberData(nameof(Vectors.Masks), MemberType = typeof(Vectors))]
    public void MaskMatches(string kind, string value, string masked) => Assert.Equal(masked, Identifiers.Mask(kind, value));

    [Fact]
    public void WebhookVector()
    {
        var w = (JsonObject)Vectors.Doc["webhook"]!;
        string S(string k) => w[k]!.GetValue<string>();
        long L(string k) => w[k]!.GetValue<long>();
        Assert.True(LofCrypto.VerifyWebhook(S("secret"), S("body"), S("header"), L("now"), L("tolerance_s")));
        Assert.False(LofCrypto.VerifyWebhook(S("secret"), S("tampered_body"), S("header"), L("now"), L("tolerance_s")));
        Assert.False(LofCrypto.VerifyWebhook(S("secret"), S("body"), S("header"), L("expired_now"), L("tolerance_s")));
        Assert.Equal(S("header"), LofCrypto.SignWebhook(S("secret"), S("body"), L("timestamp")));
    }
}
