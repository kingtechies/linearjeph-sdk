using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace LinearJeph.Lof;

/// <summary>
/// The signed per-org policy bundle (CONTRACT-v2 sections O, P and R).
/// signature = hex(HMAC-SHA256(utf8(bundle_key), canonical(bundle without "signature"))), canonical = sorted keys, no spaces, integers only.
/// </summary>
public static class PolicyBundle
{
    public static bool Verify(JsonObject bundle, string bundleKey)
    {
        if (string.IsNullOrEmpty(bundleKey) || !bundleKey.StartsWith("lofbk_", StringComparison.Ordinal)) return false;
        var sig = bundle["signature"] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
        if (sig is null) return false;
        var want = Sign(bundle, bundleKey);
        var a = Encoding.ASCII.GetBytes(want);
        var b = Encoding.ASCII.GetBytes(sig.ToLowerInvariant());
        return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
    }

    /// <summary>Computes the signature over the bundle minus its "signature" member.</summary>
    public static string Sign(JsonObject bundle, string bundleKey)
    {
        var copy = (JsonObject)bundle.DeepClone();
        copy.Remove("signature");
        var mac = HMACSHA256.HashData(Encoding.UTF8.GetBytes(bundleKey), CanonicalJson.SerializeUtf8(copy));
        return Enc.Hex(mac);
    }

    /// <summary>Parses and verifies; throws <see cref="LofException"/> (bad_bundle) when the signature does not match.</summary>
    public static JsonObject ParseVerified(string json, string bundleKey)
    {
        JsonObject? o;
        try { o = JsonNode.Parse(json) as JsonObject; }
        catch (JsonException) { o = null; }
        if (o is null) throw new LofException(0, "bad_bundle", "bundle is not a JSON object");
        if (!Verify(o, bundleKey)) throw new LofException(0, "bad_bundle", "bundle signature mismatch");
        return o;
    }
}

public enum GuardAction { Allow, Challenge, Block, RateLimited, Tarpit }

/// <summary>Facts about one request, filled by the framework guard.</summary>
public sealed class BundleRequest
{
    public string Method { get; init; } = "GET";
    /// <summary>Decoded request path without the query string.</summary>
    public string Path { get; init; } = "/";
    public string Ip { get; init; } = "";
    public string? Country { get; init; }
    public long? Asn { get; init; }
    public string? UserAgent { get; init; }
    /// <summary>"human", "likely_human", "suspicious", "bot", "ai_agent" or "verified_bot". Null means unknown.</summary>
    public string? BotVerdict { get; init; }
    /// <summary>Older name for <see cref="BotVerdict"/>; used when BotVerdict is null.</summary>
    public string? AgentClass { get; init; }
    public bool ChallengePassed { get; init; }
    public string? AccountRef { get; init; }
    public string? DeviceToken { get; init; }
    public string? Ja3 { get; init; }
    public string? Ja4 { get; init; }
    public IReadOnlyList<string> IdentifierTokens { get; init; } = Array.Empty<string>();
    /// <summary>Body size in KiB (rounded up). When null it is derived from <see cref="BodyBytes"/>.</summary>
    public long? BodyKb { get; init; }
    public long BodyBytes { get; init; }
    /// <summary>Requests in the route's rate window including this one. When null the evaluator counts with its own limiter.</summary>
    public long? RateIpCount { get; init; }
    public long? RateAccountCount { get; init; }
    /// <summary>Id of the WAF rule that fired, when the caller already ran a WAF. When null and the route has a WAF rule the built-in scanner runs.</summary>
    public string? WafHit { get; init; }
    public string? QueryString { get; init; }
    public string? JsonBody { get; init; }
    public DateTimeOffset? Now { get; init; }
}

/// <summary>Result of evaluating a bundle. <see cref="Rule"/> and <see cref="Reason"/> are the cross-language codes.</summary>
public sealed record BundleDecision(
    GuardAction Action, string Reason, string RequestId, string? RouteId = null, int RetryAfterSeconds = 0,
    string? AssessEvent = null, IReadOnlyList<string>? Flags = null, WafResult? Waf = null, string? Rule = null)
{
    public int StatusCode => Action switch
    {
        GuardAction.Allow => 200,
        GuardAction.Challenge => 401,
        GuardAction.RateLimited => 429,
        _ => 403,
    };
}

public interface IRateLimiter
{
    /// <summary>Counts one hit in a fixed window and returns the count including this hit.</summary>
    int Hit(string key, TimeSpan window, DateTimeOffset now);
}

public sealed class MemoryRateLimiter : IRateLimiter
{
    private readonly Dictionary<string, (long Window, int Count)> _m = new();
    private readonly object _gate = new();

    public int Hit(string key, TimeSpan window, DateTimeOffset now)
    {
        var w = now.ToUnixTimeSeconds() / Math.Max(1L, (long)window.TotalSeconds);
        lock (_gate)
        {
            if (_m.Count > 50_000) _m.Clear();
            var c = _m.TryGetValue(key, out var e) && e.Window == w ? e.Count + 1 : 1;
            _m[key] = (w, c);
            return c;
        }
    }
}

/// <summary>
/// Evaluates a verified bundle locally; a port of the server's <c>lofwall/evaluate.py</c> (CONTRACT-v2 sections O, P, R).
/// Order: route match, bans (unless allow-listed) and intel indicators, maintenance lockdown, virtual patches, money kill switch,
/// then the route rules: ip_deny, ip_allow, country_deny, country_allow, asn_deny, block_tor, block_datacenter, ai_agents, bots,
/// rate, hours, max_body_kb, waf, require_challenge, assess_event. Routes in <c>report</c> mode never enforce.
/// </summary>
public sealed class BundleEvaluator
{
    private readonly JsonObject _bundle;
    private readonly IRateLimiter _rate;

    public BundleEvaluator(JsonObject verifiedBundle, IRateLimiter? rate = null)
    {
        _bundle = verifiedBundle;
        _rate = rate ?? new MemoryRateLimiter();
    }

    public long Version => _bundle["version"] is JsonValue v && v.TryGetValue<long>(out var l) ? l : 0;
    public bool FailOpen => !(_bundle["fail_open"] is JsonValue v && v.TryGetValue<bool>(out var b)) || b;

    public static string NewRequestId() => "req_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();

    private static string? Str(JsonNode? n) => n is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
    private static long? Lng(JsonNode? n) => n is JsonValue v ? (v.TryGetValue<long>(out var l) ? l : v.TryGetValue<int>(out var i) ? i : null) : null;
    private static bool Bool(JsonNode? n) => n is JsonValue v && v.TryGetValue<bool>(out var b) && b;
    private static string? Scalar(JsonNode? n) => Str(n) ?? Lng(n)?.ToString(System.Globalization.CultureInfo.InvariantCulture);
    private static IEnumerable<string> Strs(JsonNode? n) =>
        n is JsonArray a ? a.Select(Scalar).Where(x => x is not null).Select(x => x!) : Enumerable.Empty<string>();
    private static JsonObject? Obj(JsonNode? n) => n as JsonObject;

    private static bool RouteMatches(JsonObject r, string method, string path)
    {
        var methods = Strs(r["methods"]).Select(m => m.ToUpperInvariant()).ToList();
        if (methods.Count > 0 && !methods.Contains(method.ToUpperInvariant())) return false;
        return Cidr.GlobMatch(Str(r["pattern"]) ?? "", path);
    }

    public JsonObject? MatchRoute(string method, string path)
    {
        if (_bundle["routes"] is not JsonArray routes) return null;
        foreach (var r in routes.OfType<JsonObject>()) if (RouteMatches(r, method, path)) return r;
        return null;
    }

    private sealed class Req
    {
        public string Method = "GET", Path = "/", Country = "", Ua = "", Account = "", Device = "", Ja3 = "", Ja4 = "";
        public IPAddress? Ip;
        public long? Asn;
        public long At;
        public IReadOnlyList<string> Identifiers = Array.Empty<string>();
    }

    private static IPAddress? ParseIp(string? text)
    {
        if (string.IsNullOrWhiteSpace(text) || !IPAddress.TryParse(text.Trim(), out var ip)) return null;
        return ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
    }

    private static bool IpIn(IPAddress? ip, IEnumerable<string> entries) => ip is not null && Cidr.MatchesAny(entries, ip);

    private static bool Expired(JsonObject e, long at) => Lng(e["expires_at"]) is { } x && at >= x;

    private static bool EntryMatches(string kind, string value, Req r)
    {
        switch (kind)
        {
            case "ip": { var ip = ParseIp(value); return ip is not null && r.Ip is not null && ip.Equals(r.Ip); }
            case "cidr": return IpIn(r.Ip, new[] { value });
            case "country": return r.Country.Length > 0 && value.ToUpperInvariant() == r.Country;
            case "asn":
            {
                var v = value.ToUpperInvariant();
                if (v.StartsWith("AS", StringComparison.Ordinal)) v = v[2..];
                return r.Asn is not null && v.Length > 0 && v.All(char.IsAsciiDigit) && long.TryParse(v, out var n) && n == r.Asn;
            }
            case "device": return r.Device.Length > 0 && value == r.Device;
            case "account": return r.Account.Length > 0 && value == r.Account;
            case "identifier": return r.Identifiers.Contains(value);
            case "user_agent": return r.Ua.Length > 0 && Cidr.WildMatch(value, r.Ua);
            case "ja3": return r.Ja3.Length > 0 && value.ToLowerInvariant() == r.Ja3;
            case "ja4": return r.Ja4.Length > 0 && value.ToLowerInvariant() == r.Ja4;
            default: return false;
        }
    }

    private static string EntryValue(JsonObject e) => Scalar(e["value"]) ?? "";

    public BundleDecision Evaluate(BundleRequest req)
    {
        var id = NewRequestId();
        var now = req.Now ?? DateTimeOffset.UtcNow;
        var r = new Req
        {
            Method = (string.IsNullOrEmpty(req.Method) ? "GET" : req.Method).ToUpperInvariant(),
            Path = string.IsNullOrEmpty(req.Path) ? "/" : req.Path,
            Ip = ParseIp(req.Ip),
            Country = (req.Country ?? "").ToUpperInvariant(),
            Asn = req.Asn,
            Ua = req.UserAgent ?? "",
            Account = req.AccountRef ?? "",
            Device = req.DeviceToken ?? "",
            Ja3 = (req.Ja3 ?? "").ToLowerInvariant(),
            Ja4 = (req.Ja4 ?? "").ToLowerInvariant(),
            At = now.ToUnixTimeSeconds(),
            Identifiers = req.IdentifierTokens,
        };
        var d = Run(req, r, now, id);
        return d with { RequestId = id };
    }

    private static BundleDecision D(GuardAction a, string? rule, string reason, string? routeId = null, int retry = 0) =>
        new(a, reason, "", routeId, retry, Rule: rule);

    private BundleDecision Run(BundleRequest q, Req r, DateTimeOffset now, string id)
    {
        var at = r.At;
        var route = MatchRoute(r.Method, r.Path);
        var routeId = route is null ? null : Scalar(route["id"]);
        var allowed = (_bundle["allow"] as JsonArray)?.OfType<JsonObject>()
            .Any(a => EntryMatches(Str(a["kind"]) ?? "", EntryValue(a), r) && !Expired(a, at)) ?? false;
        var intel = Obj(_bundle["intel"]);
        var lockdown = Obj(_bundle["lockdown"]);
        var notes = new List<(string? Rule, string Reason)>();

        // 2. bans, then threat-intel indicators
        if (!allowed)
        {
            foreach (var b in (_bundle["bans"] as JsonArray)?.OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>())
            {
                if (Expired(b, at)) continue;
                var scope = BanScope(b["scope"]);
                if (scope.Count > 0 && (routeId is null || !scope.Contains(routeId))) continue;
                if (!EntryMatches(Str(b["kind"]) ?? "", EntryValue(b), r)) continue;
                var rule = "ban:" + Scalar(b["id"]);
                switch (Str(b["action"]) ?? "block")
                {
                    case "block": return D(GuardAction.Block, rule, "ban_block", routeId);
                    case "challenge": return D(GuardAction.Challenge, rule, "ban_challenge", routeId);
                    case "step_up": return D(GuardAction.Challenge, rule, "ban_step_up", routeId);
                    case "review": notes.Add((rule, "ban_review")); break;
                }
            }
            foreach (var ind in (intel?["indicators"] as JsonArray)?.OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>())
            {
                var t = Str(ind["type"]);
                if ((t == "ip" || t == "cidr") && !Expired(ind, at) && EntryMatches(t, EntryValue(ind), r))
                    return D(GuardAction.Block, "indicator", "indicator", routeId);
            }
        }

        // 3. maintenance lockdown
        var maint = Obj(lockdown?["maintenance"]);
        if (maint is not null && Bool(maint["active"]) && !allowed)
        {
            if (!IpIn(r.Ip, Strs(maint["allow_ips"])) && !Strs(maint["allow_paths"]).Any(p => Cidr.GlobMatch(p, r.Path)))
                return D(GuardAction.Block, "lockdown.maintenance", "maintenance", routeId);
        }

        // 4. virtual patches
        var vp = Obj(_bundle["vpatch"]);
        var vmode = Str(vp?["mode"]);
        if (vmode is "report" or "block")
        {
            foreach (var v in (vp!["rules"] as JsonArray)?.OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>())
            {
                var vm = Strs(v["methods"]).Select(m => m.ToUpperInvariant()).ToList();
                if (vm.Count > 0 && !vm.Contains(r.Method)) continue;
                if (!Cidr.GlobMatch(Str(v["path"]) ?? "", r.Path)) continue;
                if (vmode == "block") return D(GuardAction.Block, "vpatch:" + Scalar(v["id"]), "vpatch", routeId);
                notes.Add(("vpatch:" + Scalar(v["id"]), "report:vpatch"));
                break;
            }
        }

        if (route is null) return Finish(notes, null, null, null);

        // 5. money kill switch
        if (Bool(route["money"]) && Bool(Obj(lockdown?["money"])?["active"]))
            return D(GuardAction.Block, "lockdown.money", "money_locked", routeId);

        // 6. route rules
        var rules = Obj(route["rules"]) ?? new JsonObject();
        var report = Str(route["mode"]) == "report";
        WafResult? wafResult = null;

        BundleDecision? Fail(string key, string code, GuardAction a = GuardAction.Block, int retry = 0)
        {
            if (report) { notes.Add(($"route:{routeId}.{key}", "report:" + code)); return null; }
            return D(a, $"route:{routeId}.{key}", code, routeId, retry);
        }

        BundleDecision? res = null;
        var ip = r.Ip;
        if (Strs(rules["ip_deny"]).Any() && IpIn(ip, Strs(rules["ip_deny"]))) res = Fail("ip_deny", "ip_deny");
        if (res is null && Strs(rules["ip_allow"]).Any() && !IpIn(ip, Strs(rules["ip_allow"]))) res = Fail("ip_allow", "ip_not_allowed");
        if (res is null && Strs(rules["country_deny"]).Any() && r.Country.Length > 0 && Strs(rules["country_deny"]).Any(c => c.ToUpperInvariant() == r.Country))
            res = Fail("country_deny", "country_deny");
        if (res is null && Strs(rules["country_allow"]).Any() && !Strs(rules["country_allow"]).Any(c => c.ToUpperInvariant() == r.Country))
            res = Fail("country_allow", "country_not_allowed");
        if (res is null && r.Asn is { } asn && rules["asn_deny"] is JsonArray ad && ad.Any(x => Lng(x) == asn || Scalar(x) == asn.ToString(System.Globalization.CultureInfo.InvariantCulture)))
            res = Fail("asn_deny", "asn_deny");
        if (res is null && Bool(rules["block_tor"]) && IpIn(ip, Strs(intel?["tor_cidrs"]))) res = Fail("block_tor", "tor");
        if (res is null && Bool(rules["block_datacenter"]) && IpIn(ip, Strs(intel?["datacenter_cidrs_compact"]))) res = Fail("block_datacenter", "datacenter");

        var verdict = string.IsNullOrEmpty(q.BotVerdict) ? (string.IsNullOrEmpty(q.AgentClass) ? null : q.AgentClass) : q.BotVerdict;
        if (verdict is null && r.Ua.Length > 0 && Strs(_bundle["ai_agent_uas"]).Any(s => r.Ua.Contains(s, StringComparison.OrdinalIgnoreCase)))
            verdict = "ai_agent";
        if (res is null && verdict == "ai_agent")
        {
            var pol = Str(rules["ai_agents"]);
            if (pol == "block") res = Fail("ai_agents", "ai_agent_block");
            else if (pol == "challenge") res = Fail("ai_agents", "ai_agent_challenge", GuardAction.Challenge);
        }
        if (res is null)
        {
            var bd = BotDecision(Str(rules["bots"]), verdict);
            if (bd is { } b2) res = Fail("bots", b2.Code, b2.Action);
        }

        var rate = Obj(rules["rate"]);
        if (res is null && rate is not null)
        {
            var window = Math.Clamp(Lng(rate["window_s"]) ?? 60, 1, 86_400);
            var perIp = Lng(rate["per_ip"]) ?? 0;
            var perAcc = Lng(rate["per_account"]) ?? 0;
            if (perIp > 0)
            {
                var n = q.RateIpCount ?? _rate.Hit($"ip|{routeId}|{q.Ip}", TimeSpan.FromSeconds(window), now);
                if (n > perIp) res = Fail("rate", "rate_ip", GuardAction.RateLimited, (int)window);
            }
            if (res is null && perAcc > 0 && r.Account.Length > 0)
            {
                var n = q.RateAccountCount ?? _rate.Hit($"acc|{routeId}|{r.Account}", TimeSpan.FromSeconds(window), now);
                if (n > perAcc) res = Fail("rate", "rate_account", GuardAction.RateLimited, (int)window);
            }
        }
        if (res is null && rules["hours"] is JsonObject hours && !InHours(hours, at)) res = Fail("hours", "outside_hours");
        if (res is null && Lng(rules["max_body_kb"]) is { } kb)
        {
            long? bodyKb = q.BodyKb ?? (q.BodyBytes > 0 ? (q.BodyBytes + 1023) / 1024 : null);
            if (bodyKb is { } got && got > kb) res = Fail("max_body_kb", "body_too_large");
        }
        var wafMode = Str(rules["waf"]);
        if (res is null && wafMode is "report" or "block")
        {
            var hit = q.WafHit;
            if (hit is null)
            {
                wafResult = new Waf { BlockMode = wafMode == "block" }.Inspect(r.Path, q.QueryString, q.JsonBody, q.BodyBytes);
                if (wafResult.Block || (wafMode == "report" && wafResult.Findings.Count > 0)) hit = wafResult.Findings.FirstOrDefault()?.Rule ?? "waf";
            }
            if (!string.IsNullOrEmpty(hit))
            {
                if (wafMode == "block") res = Fail("waf", "waf_block");
                else notes.Add(($"route:{routeId}.waf", "report:waf"));
            }
        }
        if (res is null && Bool(rules["require_challenge"]) && !q.ChallengePassed) res = Fail("require_challenge", "challenge_required", GuardAction.Challenge);
        if (res is not null) return res with { Waf = wafResult };
        return Finish(notes, route, Str(rules["assess_event"]), wafResult);
    }

    private static BundleDecision Finish(List<(string? Rule, string Reason)> notes, JsonObject? route, string? assess, WafResult? waf)
    {
        var routeId = route is null ? null : Scalar(route["id"]);
        var flags = notes.Select(n => n.Reason).ToList();
        if (notes.Count > 0) return new BundleDecision(GuardAction.Allow, notes[0].Reason, "", routeId, AssessEvent: assess, Flags: flags, Waf: waf, Rule: notes[0].Rule);
        if (route is null) return new BundleDecision(GuardAction.Allow, "no_route", "", null, Flags: flags, Rule: null);
        if (!string.IsNullOrEmpty(assess)) return new BundleDecision(GuardAction.Allow, "assess:" + assess, "", routeId, AssessEvent: assess, Flags: flags, Waf: waf, Rule: "route:" + routeId);
        return new BundleDecision(GuardAction.Allow, "ok", "", routeId, Flags: flags, Waf: waf, Rule: "route:" + routeId);
    }

    /// <summary>Bundle scope is "app" (everywhere) or {"routes":[ids]}; a bare id list is accepted too.</summary>
    private static List<string> BanScope(JsonNode? scope) => scope switch
    {
        JsonObject o => Strs(o["routes"]).ToList(),
        JsonArray a => Strs(a).ToList(),
        _ => new List<string>(),
    };

    private static (GuardAction Action, string Code)? BotDecision(string? policy, string? verdict)
    {
        if (string.IsNullOrEmpty(policy) || policy == "allow" || verdict is not ("bot" or "suspicious" or "verified_bot")) return null;
        switch (policy)
        {
            case "allow_verified":
                if (verdict == "bot") return (GuardAction.Block, "bot_block");
                if (verdict == "suspicious") return (GuardAction.Challenge, "bot_challenge");
                break;
            case "challenge":
                if (verdict is "bot" or "suspicious") return (GuardAction.Challenge, "bot_challenge");
                break;
            case "block": return (GuardAction.Block, "bot_block");
        }
        return null;
    }

    private static int Minutes(string? t)
    {
        var p = (t ?? "").Split(':', 2);
        return int.Parse(p[0], System.Globalization.CultureInfo.InvariantCulture) * 60 + int.Parse(p[1], System.Globalization.CultureInfo.InvariantCulture);
    }

    private static bool InHours(JsonObject hours, long at)
    {
        if (hours["allow"] is not JsonArray windows || windows.Count == 0) return true;
        TimeZoneInfo zone;
        try { zone = TimeZoneInfo.FindSystemTimeZoneById(Str(hours["tz"]) ?? "UTC"); }
        catch (Exception e) when (e is TimeZoneNotFoundException or InvalidTimeZoneException) { zone = TimeZoneInfo.Utc; }
        var local = TimeZoneInfo.ConvertTime(DateTimeOffset.FromUnixTimeSeconds(at), zone);
        var mins = local.Hour * 60 + local.Minute;
        foreach (var w in windows.OfType<JsonArray>())
        {
            if (w.Count != 2) continue;
            int s, e;
            try { s = Minutes(Str(w[0])); e = Minutes(Str(w[1])); }
            catch (Exception ex) when (ex is FormatException or IndexOutOfRangeException or OverflowException) { continue; }
            if (s == e) return true;
            if ((s < e && s <= mins && mins < e) || (s > e && (mins >= s || mins < e))) return true;
        }
        return false;
    }
}
