using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using LinearJeph.Lof;
using LinearJeph.Lof.AspNetCore;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Xunit;

namespace LinearJeph.Lof.Tests;

public sealed class FakeServer : IDisposable
{
    public sealed record Seen(string Method, string Path, string Query, string Body, System.Collections.Specialized.NameValueCollection Headers);
    private readonly HttpListener _l = new();
    private readonly Task _loop;
    public List<Seen> Requests { get; } = new();
    public Func<Seen, int, (int Status, string Body, Dictionary<string, string>? Headers)> Handler { get; set; } = (_, _) => (200, "{}", null);
    public string Url { get; }

    public FakeServer()
    {
        var tcp = new TcpListener(IPAddress.Loopback, 0); tcp.Start(); var port = ((IPEndPoint)tcp.LocalEndpoint).Port; tcp.Stop();
        Url = $"http://127.0.0.1:{port}";
        _l.Prefixes.Add(Url + "/"); _l.Start();
        _loop = Task.Run(async () =>
        {
            while (_l.IsListening)
            {
                HttpListenerContext c;
                try { c = await _l.GetContextAsync(); } catch { break; }
                string body; using (var sr = new StreamReader(c.Request.InputStream, Encoding.UTF8)) body = await sr.ReadToEndAsync();
                var seen = new Seen(c.Request.HttpMethod, c.Request.Url!.AbsolutePath, c.Request.Url.Query, body, c.Request.Headers);
                int n; lock (Requests) { Requests.Add(seen); n = Requests.Count; }
                var (st, rb, hd) = Handler(seen, n);
                c.Response.StatusCode = st;
                if (hd is not null) foreach (var kv in hd) c.Response.Headers[kv.Key] = kv.Value;
                var bytes = Encoding.UTF8.GetBytes(rb); c.Response.ContentType = "application/json";
                await c.Response.OutputStream.WriteAsync(bytes); c.Response.Close();
            }
        });
    }
    public void Dispose() { _l.Close(); }
}

public class ClientTests
{
    private const string Key = "ljk_" + "test1234_" + "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    private static LofClient Make(FakeServer s) => new(Key, s.Url) { BaseDelay = TimeSpan.FromMilliseconds(1), Sleeper = (_, _) => Task.CompletedTask };

    [Fact] public void RequiresKey() => Assert.Throws<ArgumentException>(() => new LofClient(" "));
    [Fact] public void RefusesHttpRemote() => Assert.Throws<ArgumentException>(() => new LofClient(Key, "http://example.com"));
    [Fact] public void AllowsHttpLocalhost() => new LofClient(Key, "http://localhost:1234").Dispose();
    [Fact] public void RefusesGarbageBase() => Assert.Throws<ArgumentException>(() => new LofClient(Key, "not a url"));

    [Fact] public async Task AssessSendsAuthAndIdempotencyFromEventId()
    {
        using var s = new FakeServer { Handler = (_, _) => (200, "{\"decision\":\"allow\",\"score\":12}", null) };
        using var c = Make(s);
        var r = await c.AssessAsync(new JsonObject { ["event"] = "transfer", ["event_id"] = "evt_1", ["amount_kobo"] = 250000L });
        Assert.Equal("allow", r["decision"]!.GetValue<string>());
        var seen = s.Requests.Single();
        Assert.Equal("POST", seen.Method); Assert.Equal("/api/v1/lof/assess", seen.Path);
        Assert.Equal("Bearer " + Key, seen.Headers["Authorization"]);
        Assert.Equal("evt_1", seen.Headers["Idempotency-Key"]);
        Assert.StartsWith("linearjeph-lof-dotnet/", seen.Headers["User-Agent"]);
        Assert.Contains("\"amount_kobo\":250000", seen.Body);
    }
    [Fact] public async Task RetryReusesIdempotencyKey()
    {
        using var s = new FakeServer { Handler = (_, n) => n < 3 ? (503, "{}", null) : (200, "{\"ok\":true}", null) };
        using var c = Make(s);
        var r = await c.OutcomeAsync("asm_1", "fraud");
        Assert.True(r["ok"]!.GetValue<bool>());
        Assert.Equal(3, s.Requests.Count);
        Assert.Single(s.Requests.Select(x => x.Headers["Idempotency-Key"]).Distinct());
    }
    [Fact] public async Task RetryAfterHonoured()
    {
        var slept = new List<TimeSpan>();
        using var s = new FakeServer { Handler = (_, n) => n == 1 ? (429, "{}", new() { ["Retry-After"] = "2" }) : (200, "{}", null) };
        using var c = new LofClient(Key, s.Url) { Sleeper = (d, _) => { slept.Add(d); return Task.CompletedTask; } };
        await c.StatusAsync();
        Assert.Equal(TimeSpan.FromSeconds(2), Assert.Single(slept));
    }
    [Fact] public async Task GivesUpAfterMaxRetries()
    {
        using var s = new FakeServer { Handler = (_, _) => (500, "{}", null) };
        using var c = Make(s); c.MaxRetries = 2;
        var e = await Assert.ThrowsAsync<LofException>(() => c.StatusAsync());
        Assert.Equal(500, e.Status); Assert.Equal(3, s.Requests.Count);
    }
    [Fact] public async Task MapsHouseErrorShape()
    {
        using var s = new FakeServer { Handler = (_, _) => (402, "{\"error\":{\"code\":\"plan_required\",\"message\":\"Subscribe to LOF\"}}", null) };
        using var c = Make(s);
        var e = await Assert.ThrowsAsync<LofException>(() => c.StatusAsync());
        Assert.Equal(402, e.Status); Assert.Equal("plan_required", e.Code); Assert.Single(s.Requests);
    }
    [Fact] public async Task NoRetryOn4xx()
    {
        using var s = new FakeServer { Handler = (_, _) => (400, "{}", null) };
        using var c = Make(s);
        await Assert.ThrowsAsync<LofException>(() => c.StatusAsync());
        Assert.Single(s.Requests);
    }
    [Fact] public async Task BadJsonBodyIsBadResponse()
    {
        using var s = new FakeServer { Handler = (_, _) => (200, "[1,2]", null) };
        using var c = Make(s);
        Assert.Equal("bad_response", (await Assert.ThrowsAsync<LofException>(() => c.StatusAsync())).Code);
    }
    [Fact] public async Task FloatMoneyRefusedBeforeSending()
    {
        using var s = new FakeServer(); using var c = Make(s);
        await Assert.ThrowsAsync<ArgumentException>(() => c.AssessAsync(new JsonObject { ["amount_kobo"] = 10.5 }));
        Assert.Empty(s.Requests);
    }
    [Fact] public async Task CheckRefusesRawIdentifier()
    {
        using var s = new FakeServer(); using var c = Make(s);
        await Assert.ThrowsAsync<ArgumentException>(() => c.CheckAsync(new[] { ("bvn", "22212345678") }));
        Assert.Empty(s.Requests);
    }
    [Fact] public async Task CheckSendsTokens()
    {
        using var s = new FakeServer(); using var c = Make(s);
        var tok = Identifiers.Tokenize("bvn", "22212345678");
        await c.CheckAsync(new[] { ("bvn", tok) }, new[] { "1.2.3.4" });
        Assert.Contains(tok, s.Requests[0].Body); Assert.Contains("1.2.3.4", s.Requests[0].Body); Assert.DoesNotContain("22212345678", s.Requests[0].Body);
    }
    [Fact] public async Task AssessmentsBuildsQuery()
    {
        using var s = new FakeServer(); using var c = Make(s);
        await c.AssessmentsAsync("deny", "transfer", 10, 20);
        Assert.Equal("?decision=deny&event=transfer&limit=10&offset=20", s.Requests[0].Query);
    }
    [Fact] public async Task SweepUsesReferenceAsKey()
    {
        using var s = new FakeServer(); using var c = Make(s);
        await c.SweepAsync(new JsonObject { ["reference"] = "sw_9", ["amount_kobo"] = 5L });
        Assert.Equal("sw_9", s.Requests[0].Headers["Idempotency-Key"]);
    }
    [Fact] public async Task PolicyPutUsesPut() { using var s = new FakeServer(); using var c = Make(s); await c.PolicyPutAsync(new JsonObject { ["deny"] = 850 }); Assert.Equal("PUT", s.Requests[0].Method); }
    [Fact] public async Task GetHasNoIdempotencyKey() { using var s = new FakeServer(); using var c = Make(s); await c.OverviewAsync(); Assert.Null(s.Requests[0].Headers["Idempotency-Key"]); }

    [Fact] public async Task CasesEndpoints()
    {
        using var s = new FakeServer(); using var c = Make(s);
        await c.Cases.ListAsync("open", 5); await c.Cases.GetAsync("c1"); await c.Cases.AssignAsync("c1", "a@b.ng"); await c.Cases.NoteAsync("c1", "hi");
        await c.Cases.ResolveAsync("c1", "confirmed_fraud", "n", true, "mule");
        var p = s.Requests.Select(r => r.Method + " " + r.Path).ToList();
        Assert.Equal(new[] { "GET /api/v1/lof/cases", "GET /api/v1/lof/cases/c1", "POST /api/v1/lof/cases/c1/assign", "POST /api/v1/lof/cases/c1/notes", "POST /api/v1/lof/cases/c1/resolve" }, p);
        Assert.Contains("report_to_consortium", s.Requests[4].Body);
    }
    [Fact] public async Task ReportsAndDownload()
    {
        using var s = new FakeServer { Handler = (r, _) => r.Path.EndsWith("download") ? (200, "a,b\n1,2\n", null) : (200, "{}", null) };
        using var c = Make(s);
        await c.Reports.StrAsync(new[] { "c1" }, "narr"); await c.Reports.CtrAsync("2026-01-01", "2026-01-31"); await c.Reports.ListAsync();
        Assert.Equal("a,b\n1,2\n", await c.Reports.DownloadAsync("r1", "csv"));
        Assert.Equal("?format=csv", s.Requests[3].Query);
    }
    [Fact] public async Task WebhooksEndpoints()
    {
        using var s = new FakeServer(); using var c = Make(s);
        await c.Webhooks.CreateAsync("https://x.ng/h", new[] { "case.opened" }); await c.Webhooks.ListAsync(); await c.Webhooks.TestAsync("w1"); await c.Webhooks.DeliveriesAsync("w1"); await c.Webhooks.DeleteAsync("w1");
        Assert.Equal("DELETE", s.Requests[4].Method); Assert.Equal("/api/v1/lof/webhooks/w1/deliveries", s.Requests[3].Path);
    }
    [Fact] public async Task ScreenAndLists()
    {
        using var s = new FakeServer(); using var c = Make(s);
        await c.ScreenAsync("Ada Obi", "person", "1980-01-01", "NG", 90); await c.ScreenLists.CreateAsync("vip", new JsonArray()); await c.ScreenLists.ListAsync(); await c.ScreenLists.DeleteAsync("l1"); await c.ScreenStatusAsync();
        Assert.Contains("\"threshold\":90", s.Requests[0].Body); Assert.Equal("/api/v1/lof/screen/status", s.Requests[4].Path);
    }
    [Fact] public async Task VaultEndpoints()
    {
        using var s = new FakeServer(); using var c = Make(s);
        await c.Vault.TokenizeAsync("bvn", "22212345678"); await c.Vault.DetokenizeAsync("lofv_x", "kyc review"); await c.Vault.DeleteAsync("lofv_x"); await c.Vault.RotateAsync(); await c.Vault.StatsAsync();
        Assert.Equal("/api/v1/lof/vault/detokenize", s.Requests[1].Path); Assert.Contains("kyc review", s.Requests[1].Body); Assert.Equal("DELETE", s.Requests[2].Method);
    }
    [Fact] public async Task AuditEndpointsAndExport()
    {
        using var s = new FakeServer { Handler = (r, _) => r.Path.EndsWith("export") ? (200, "{\"seq\":1}\n{\"seq\":2}\n", null) : (200, "{}", null) };
        using var c = Make(s);
        await c.Audit.AppendAsync("alice", "login", "user:1", new JsonObject { ["ip"] = "1.2.3.4" }); await c.Audit.ListAsync(2, 10); await c.Audit.VerifyAsync();
        Assert.Equal(2, (await c.Audit.ExportAsync(1)).Split('\n', StringSplitOptions.RemoveEmptyEntries).Length);
        Assert.Equal("?from_seq=2&limit=10", s.Requests[1].Query);
    }
    [Fact] public async Task RulesEndpoints()
    {
        using var s = new FakeServer(); using var c = Make(s);
        await c.Rules.ListAsync(); await c.Rules.CreateAsync(new JsonObject()); await c.Rules.UpdateAsync("r1", new JsonObject()); await c.Rules.DeleteAsync("r1"); await c.Rules.TestAsync(new JsonObject(), new JsonObject());
        Assert.Equal("PUT", s.Requests[2].Method); Assert.Equal("/api/v1/lof/rules/test", s.Requests[4].Path);
    }
    [Fact] public async Task BotNetEdgeAiEndpoints()
    {
        using var s = new FakeServer(); using var c = Make(s);
        await c.Bot.ClassifyAsync(new JsonObject { ["ip"] = "1.2.3.4" }); await c.Bot.VerifyAsync("lofc_x", "1.2.3.4"); await c.Bot.OverviewAsync(); await c.Bot.SurgeAsync();
        await c.Net.LookupAsync(new[] { "1.2.3.4" }); await c.Net.GraphAsync("a1", hours: 12); await c.Net.CreateBundleKeyAsync(); await c.Net.CreateBanAsync(new JsonObject()); await c.Net.BlocksAsync();
        await c.Edge.AddDomainAsync("example.ng"); await c.Edge.CheckDomainAsync("d1"); await c.Ai.InspectAsync("input", "hi"); await c.Ai.ToolGuardAsync("transfer", new JsonObject(), "u1");
        Assert.Equal(13, s.Requests.Count); Assert.Equal("?account_ref=a1&hours=12", s.Requests[5].Query); Assert.Equal("/api/v1/lof/ai/tool-guard", s.Requests[12].Path);
    }
    [Fact] public async Task PolicyBundleEtagAnd304()
    {
        using var s = new FakeServer { Handler = (r, _) => r.Headers["If-None-Match"] == "\"v1\"" ? (304, "", null) : (200, "{\"version\":1}", new() { ["ETag"] = "\"v1\"" }) };
        using var c = Make(s);
        var (b, etag) = await c.Net.PolicyBundleAsync();
        Assert.NotNull(b); Assert.Equal("\"v1\"", etag);
        var (b2, etag2) = await c.Net.PolicyBundleAsync(etag);
        Assert.Null(b2); Assert.Equal("\"v1\"", etag2);
    }
    [Fact] public async Task ContestIsWrittenWithoutExtraFuss() { using var s = new FakeServer(); using var c = Make(s); await c.ContestAsync("bvn", "x", "a@b.ng", "mine"); Assert.Equal("/api/v1/lof/contest", s.Requests[0].Path); }
}

public class MiddlewareTests
{
    private static LofMiddleware Mw(LofOptions o, RequestDelegate next) =>
        new(next, o, new LofEventReporter(), Microsoft.Extensions.Logging.Abstractions.NullLogger<LofMiddleware>.Instance);

    private static DefaultHttpContext Ctx(string method = "GET", string path = "/x", string? query = null, string ip = "8.8.8.8")
    {
        var c = new DefaultHttpContext();
        c.Request.Method = method; c.Request.Path = path; if (query is not null) c.Request.QueryString = new QueryString(query);
        c.Connection.RemoteIpAddress = IPAddress.Parse(ip);
        c.Response.Body = new MemoryStream();
        return c;
    }

    private const string BundleKey = "lofbk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private static BundleCache CacheFor(string rulesJson)
    {
        var b = (JsonObject)JsonNode.Parse("{\"version\":1," + rulesJson + "}")!;
        b["signature"] = PolicyBundle.Sign(b, BundleKey);
        return new BundleCache((e, ct) => Task.FromResult<(JsonObject?, string?)>((b, null)), BundleKey);
    }

    [Fact] public async Task AddsRequestIdAndSecurityHeaders()
    {
        var c = Ctx(); var called = false;
        await Mw(new LofOptions(), ctx => { called = true; return ctx.Response.StartAsync(); }).InvokeAsync(c);
        Assert.True(called); Assert.StartsWith("req_", c.Response.Headers["LOF-Request-Id"].ToString());
    }
    [Fact] public async Task OversizedBodyGets413()
    {
        var c = Ctx("POST"); c.Request.ContentLength = 5000;
        await Mw(new LofOptions { MaxBodyBytes = 1000 }, _ => Task.CompletedTask).InvokeAsync(c);
        Assert.Equal(413, c.Response.StatusCode);
    }
    [Fact] public async Task BundleBlockGives403WithJsonBody()
    {
        var c = Ctx(ip: "198.51.100.5");
        var o = new LofOptions { Bundle = CacheFor("\"routes\":[],\"bans\":[{\"kind\":\"cidr\",\"value\":\"198.51.100.0/24\",\"action\":\"block\"}]") };
        var called = false; await Mw(o, _ => { called = true; return Task.CompletedTask; }).InvokeAsync(c);
        Assert.False(called); Assert.Equal(403, c.Response.StatusCode);
        c.Response.Body.Position = 0; var body = new StreamReader(c.Response.Body).ReadToEnd();
        Assert.Contains("ban_block", body); Assert.Contains("request_id", body);
    }
    [Fact] public async Task ChallengeRouteGives401WithHeader()
    {
        var c = Ctx(path: "/login");
        var o = new LofOptions { Bundle = CacheFor("\"routes\":[{\"id\":\"l\",\"pattern\":\"/login\",\"rules\":{\"require_challenge\":true}}]") };
        await Mw(o, _ => Task.CompletedTask).InvokeAsync(c);
        Assert.Equal(401, c.Response.StatusCode); Assert.Equal("required", c.Response.Headers["LOF-Challenge"].ToString());
    }
    [Fact] public async Task RateLimitedGives429WithRetryAfter()
    {
        var o = new LofOptions { Bundle = CacheFor("\"routes\":[{\"id\":\"p\",\"pattern\":\"/p\",\"rules\":{\"rate\":{\"per_ip\":1,\"window_s\":60}}}]") };
        var mw = Mw(o, _ => Task.CompletedTask);
        await mw.InvokeAsync(Ctx(path: "/p")); var c2 = Ctx(path: "/p"); await mw.InvokeAsync(c2);
        Assert.Equal(429, c2.Response.StatusCode); Assert.Equal("60", c2.Response.Headers["Retry-After"].ToString());
    }
    [Fact] public async Task WafBlockMode()
    {
        var c = Ctx(path: "/s", query: "?q=%3Cscript%3Ealert(1)%3C/script%3E");
        await Mw(new LofOptions { Waf = new Waf { BlockMode = true } }, _ => Task.CompletedTask).InvokeAsync(c);
        Assert.Equal(403, c.Response.StatusCode);
    }
    [Fact] public async Task WafReportOnlyPassesThrough()
    {
        var c = Ctx(path: "/s", query: "?q=%3Cscript%3E"); var called = false;
        await Mw(new LofOptions(), _ => { called = true; return Task.CompletedTask; }).InvokeAsync(c);
        Assert.True(called); Assert.NotNull(c.Items["lof.waf"]);
    }
    [Fact] public async Task CsrfRejectsUnsafeMethodWithoutToken()
    {
        var o = new LofOptions { CsrfSecret = Encoding.ASCII.GetBytes("csrf-secret-csrf-secret-csrf-sec"), CsrfSessionId = _ => "s1" };
        var c = Ctx("POST"); await Mw(o, _ => Task.CompletedTask).InvokeAsync(c);
        Assert.Equal(403, c.Response.StatusCode);
    }
    [Fact] public async Task CsrfAcceptsMatchingDoubleSubmit()
    {
        var secret = Encoding.ASCII.GetBytes("csrf-secret-csrf-secret-csrf-sec");
        var o = new LofOptions { CsrfSecret = secret, CsrfSessionId = _ => "s1" };
        var tok = Csrf.Issue("s1", secret);
        var c = Ctx("POST"); c.Request.Headers["X-CSRF-Token"] = tok; c.Request.Headers["Cookie"] = "__Host-csrf=" + tok;
        var called = false; await Mw(o, _ => { called = true; return Task.CompletedTask; }).InvokeAsync(c);
        Assert.True(called);
    }
    [Fact] public async Task CsrfSkippedForGet()
    {
        var o = new LofOptions { CsrfSecret = Encoding.ASCII.GetBytes("csrf-secret-csrf-secret-csrf-sec"), CsrfSessionId = _ => "s1" };
        var called = false; await Mw(o, _ => { called = true; return Task.CompletedTask; }).InvokeAsync(Ctx("GET"));
        Assert.True(called);
    }

    private static async Task<(DefaultHttpContext Ctx, bool Called)> AssessRun(string decision, bool failOpen, bool serverDown = false, bool blockOnReview = false)
    {
        using var s = new FakeServer { Handler = (_, _) => serverDown ? (500, "{}", null) : (200, "{\"decision\":\"" + decision + "\",\"score\":900}", null) };
        using var client = new LofClient("ljk_" + "test1234_" + new string('x', 32), s.Url) { MaxRetries = 0 };
        var o = new LofOptions
        {
            Client = client, FailOpen = failOpen, BlockOnReview = blockOnReview,
            Bundle = CacheFor("\"routes\":[{\"id\":\"t\",\"pattern\":\"/transfer\",\"rules\":{\"assess_event\":\"transfer\"}}]"),
            AssessRequestFactory = (_, ev) => new JsonObject { ["event"] = ev, ["event_id"] = "e1", ["user_ref"] = "u1" },
        };
        var c = Ctx("POST", "/transfer"); var called = false;
        await Mw(o, _ => { called = true; return Task.CompletedTask; }).InvokeAsync(c);
        return (c, called);
    }
    [Fact] public async Task AssessDenyBlocks() { var (c, called) = await AssessRun("deny", true); Assert.False(called); Assert.Equal(403, c.Response.StatusCode); }
    [Fact] public async Task AssessStepUpGives401() { var (c, called) = await AssessRun("step_up", true); Assert.False(called); Assert.Equal(401, c.Response.StatusCode); Assert.Equal("required", c.Response.Headers["LOF-Step-Up"].ToString()); }
    [Fact] public async Task AssessAllowPassesAndStoresResult() { var (c, called) = await AssessRun("allow", true); Assert.True(called); Assert.NotNull(c.Items[LofMiddleware.DecisionItemKey]); }
    [Fact] public async Task AssessReviewPassesByDefault() { var (_, called) = await AssessRun("review", true); Assert.True(called); }
    [Fact] public async Task AssessReviewBlocksWhenConfigured() { var (c, called) = await AssessRun("review", true, blockOnReview: true); Assert.False(called); Assert.Equal(403, c.Response.StatusCode); }
    [Fact] public async Task AssessFailOpenWhenServerDown() { var (_, called) = await AssessRun("allow", failOpen: true, serverDown: true); Assert.True(called); }
    [Fact] public async Task AssessFailClosedWhenServerDown() { var (c, called) = await AssessRun("allow", failOpen: false, serverDown: true); Assert.False(called); Assert.Equal(503, c.Response.StatusCode); }
    [Fact] public async Task BundleUnavailableFailClosed()
    {
        var o = new LofOptions { FailOpen = false, Bundle = new BundleCache((e, ct) => throw new LofException(503, "x", "down"), BundleKey) };
        var c = Ctx(); await Mw(o, _ => Task.CompletedTask).InvokeAsync(c); Assert.Equal(503, c.Response.StatusCode);
    }
    [Fact] public async Task BundleUnavailableFailOpen()
    {
        var o = new LofOptions { Bundle = new BundleCache((e, ct) => throw new LofException(503, "x", "down"), BundleKey) };
        var called = false; await Mw(o, _ => { called = true; return Task.CompletedTask; }).InvokeAsync(Ctx()); Assert.True(called);
    }
    [Fact] public async Task EventReporterBatches()
    {
        using var s = new FakeServer(); using var c = new LofClient("ljk_" + "test1234_" + new string('x', 32), s.Url);
        var r = new LofEventReporter(); r.Enqueue("1.2.3.4", "/.env", 404, "curl", DateTimeOffset.UtcNow); r.Enqueue("1.2.3.4", "/wp-admin", 404, null, DateTimeOffset.UtcNow);
        Assert.Equal(2, await r.FlushAsync(c)); Assert.Equal(0, await r.FlushAsync(c));
        Assert.Contains("/.env", s.Requests[0].Body);
    }
}

public class LoggerTests
{
    private sealed class Capture : ILoggerProvider, ILogger
    {
        public List<string> Lines { get; } = new();
        public ILogger CreateLogger(string c) => this;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel l) => true;
        public void Log<TState>(LogLevel l, EventId e, TState s, Exception? x, Func<TState, Exception?, string> f) => Lines.Add(f(s, x));
        public void Dispose() { }
    }

    [Fact] public void RedactsStructuredArguments()
    {
        var cap = new Capture();
        using var factory = LoggerFactory.Create(b => b.AddProvider(new PiiRedactingLoggerProvider(cap)));
        factory.CreateLogger("t").LogInformation("transfer for {Phone} bvn {Bvn} by {Mail}", "08031234567", "22212345678", "ada@example.ng");
        var line = Assert.Single(cap.Lines);
        Assert.DoesNotContain("08031234567", line); Assert.DoesNotContain("22212345678", line); Assert.DoesNotContain("ada@example.ng", line);
        Assert.Contains("transfer for", line);
    }
    [Fact] public void KeepsCleanMessages()
    {
        var cap = new Capture();
        using var factory = LoggerFactory.Create(b => b.AddProvider(new PiiRedactingLoggerProvider(cap)));
        factory.CreateLogger("t").LogWarning("assess timeout after {Ms} ms", 800);
        Assert.Equal("assess timeout after 800 ms", Assert.Single(cap.Lines));
    }
}
