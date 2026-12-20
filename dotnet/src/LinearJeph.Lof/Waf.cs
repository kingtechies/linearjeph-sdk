using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace LinearJeph.Lof;

public sealed record WafFinding(string Rule, string Location, int Weight);

public sealed record WafResult(int Score, IReadOnlyList<WafFinding> Findings, bool Block);

/// <summary>
/// Score-based heuristics for SQL injection, XSS, path traversal and command injection on the path, query and JSON
/// string values. Report-only by default: <c>Block</c> is only set when <see cref="BlockMode"/> is on and the score
/// reaches <see cref="BlockThreshold"/>. This is a seatbelt, not a replacement for parameterised queries and output encoding.
/// </summary>
public sealed class Waf
{
    private static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(50);

    private static readonly (string Name, Regex Re, int Weight)[] Rules =
    {
        ("sqli.union", Make(@"\bunion\b[\s/\*]+(all[\s/\*]+)?select\b"), 8),
        ("sqli.tautology", Make(@"['""]\s*(or|and)\s+['""\d][^=<>]{0,20}[=<>]"), 8),
        ("sqli.stacked", Make(@";\s*(drop|delete|insert|update|alter|truncate|exec)\b"), 9),
        ("sqli.sleep", Make(@"\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\("), 8),
        ("sqli.comment", Make(@"(--|#|/\*)\s*$"), 3),
        ("sqli.infoschema", Make(@"\binformation_schema\b|\bsqlite_master\b|\bpg_catalog\b"), 6),
        ("xss.script", Make(@"<\s*script\b"), 9),
        ("xss.handler", Make(@"\bon(error|load|click|mouseover|focus)\s*="), 7),
        ("xss.jsurl", Make(@"javascript\s*:"), 7),
        ("xss.tag", Make(@"<\s*(iframe|object|embed|svg)\b"), 6),
        ("path.traversal", Make(@"(\.\.[/\\])|(%2e%2e(%2f|%5c|/|\\))|(\.\.%2f)"), 8),
        ("path.sensitive", Make(@"/etc/(passwd|shadow)|\\windows\\system32|/proc/self"), 9),
        ("cmd.chain", Make(@"[;|&]\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh|powershell)\b"), 9),
        ("cmd.subst", Make(@"\$\(|`[^`]+`"), 6),
        ("null.byte", Make(@"%00|\x00"), 6),
    };

    private static Regex Make(string p) =>
        new(p, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, Timeout);

    public bool BlockMode { get; init; }
    public int BlockThreshold { get; init; } = 8;
    public int MaxBodyBytes { get; init; } = 1_048_576;
    public int MaxJsonDepth { get; init; } = 20;
    public int MaxStrings { get; init; } = 2000;

    public WafResult Inspect(string? path, string? query, string? jsonBody = null, long bodyLength = 0)
    {
        var findings = new List<WafFinding>();
        if (bodyLength > MaxBodyBytes) findings.Add(new WafFinding("body.too_large", "body", 20));
        Scan(path, "path", findings);
        Scan(query, "query", findings);
        if (!string.IsNullOrEmpty(jsonBody) && bodyLength <= MaxBodyBytes)
        {
            try
            {
                var node = JsonNode.Parse(jsonBody, null, new System.Text.Json.JsonDocumentOptions { MaxDepth = MaxJsonDepth });
                var budget = MaxStrings;
                Walk(node, "body", findings, ref budget);
            }
            catch (System.Text.Json.JsonException) { findings.Add(new WafFinding("json.malformed_or_deep", "body", 4)); }
        }
        // each rule counts once per location, so a long attack string cannot inflate the score without limit
        var score = findings.Sum(f => f.Weight);
        return new WafResult(score, findings, BlockMode && score >= BlockThreshold);
    }

    private void Walk(JsonNode? n, string loc, List<WafFinding> f, ref int budget)
    {
        switch (n)
        {
            case JsonObject o:
                foreach (var kv in o) { Scan(kv.Key, loc, f); Walk(kv.Value, loc + "." + kv.Key, f, ref budget); }
                break;
            case JsonArray a:
                foreach (var x in a) Walk(x, loc + "[]", f, ref budget);
                break;
            case JsonValue v when v.TryGetValue<string>(out var s):
                if (budget-- > 0) Scan(s, loc, f);
                break;
        }
    }

    private static void Scan(string? input, string loc, List<WafFinding> f)
    {
        if (string.IsNullOrEmpty(input)) return;
        var text = input.Length > 8192 ? input[..8192] : input;
        string decoded;
        try { decoded = Uri.UnescapeDataString(text.Replace("+", " ", StringComparison.Ordinal)); }
        catch (UriFormatException) { decoded = text; }
        foreach (var (name, re, weight) in Rules)
        {
            try
            {
                if (re.IsMatch(text) || (decoded != text && re.IsMatch(decoded))) f.Add(new WafFinding(name, loc, weight));
            }
            catch (RegexMatchTimeoutException) { f.Add(new WafFinding("regex.timeout", loc, 5)); }
        }
    }
}
