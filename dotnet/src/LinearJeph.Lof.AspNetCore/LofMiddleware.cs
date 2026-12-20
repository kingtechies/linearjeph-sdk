using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using LinearJeph.Lof;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace LinearJeph.Lof.AspNetCore;

/// <summary>Settings for <see cref="LofMiddleware"/>. Everything is optional; unset parts are skipped.</summary>
public sealed class LofOptions
{
    public LofClient? Client { get; set; }
    /// <summary>Policy bundle cache (routes, bans, per-route rules evaluated locally).</summary>
    public BundleCache? Bundle { get; set; }
    /// <summary>Fail-open (default) lets requests through when LOF is unreachable, with a logged warning.</summary>
    public bool FailOpen { get; set; } = true;
    public TimeSpan AssessTimeout { get; set; } = TimeSpan.FromMilliseconds(800);
    public bool AddSecurityHeaders { get; set; } = true;
    public SecurityHeaderOptions Headers { get; set; } = new();
    public long MaxBodyBytes { get; set; } = 1_048_576;
    /// <summary>Report-only by default. BlockMode rejects requests whose score reaches the threshold.</summary>
    public Waf? Waf { get; set; } = new();
    /// <summary>Builds the assess request for a route whose bundle rule has assess_event. Return null to skip.</summary>
    public Func<HttpContext, string, JsonObject?>? AssessRequestFactory { get; set; }
    /// <summary>When true, a "review" decision is rejected too. Default: allow it through and expose the result.</summary>
    public bool BlockOnReview { get; set; }
    /// <summary>Session id for CSRF checks; null disables CSRF.</summary>
    public Func<HttpContext, string?>? CsrfSessionId { get; set; }
    public byte[]? CsrfSecret { get; set; }
    public string CsrfHeader { get; set; } = "X-CSRF-Token";
    public string CsrfCookie { get; set; } = "__Host-csrf";
    /// <summary>Resolves agent class: "human", "verified_bot", "bot", "ai_agent" (for example by calling bot/classify).</summary>
    public Func<HttpContext, string?>? AgentClassifier { get; set; }
    public Func<HttpContext, string?>? AccountRef { get; set; }
    public bool ReportProbeEvents { get; set; }
}

/// <summary>Bounded, drop-on-full queue of probe events (ip, path, status, ua, at) flushed in batches to net/events.</summary>
public sealed class LofEventReporter
{
    private readonly Channel<JsonObject> _q = Channel.CreateBounded<JsonObject>(new BoundedChannelOptions(1000) { FullMode = BoundedChannelFullMode.DropWrite });
    public bool Enqueue(string ip, string path, int status, string? ua, DateTimeOffset at) =>
        _q.Writer.TryWrite(new JsonObject { ["ip"] = ip, ["path"] = path, ["status"] = status, ["ua"] = ua ?? "", ["at"] = at.ToUnixTimeSeconds() });

    public async Task<int> FlushAsync(LofClient client, int max = 100, CancellationToken ct = default)
    {
        var batch = new JsonArray();
        while (batch.Count < max && _q.Reader.TryRead(out var e)) batch.Add(e);
        if (batch.Count == 0) return 0;
        await client.Net.EventsAsync(batch, ct).ConfigureAwait(false);
        return batch.Count;
    }
}

internal sealed class LofEventFlusher : BackgroundService
{
    private readonly LofEventReporter _r; private readonly LofOptions _o; private readonly ILogger<LofEventFlusher> _log;
    public LofEventFlusher(LofEventReporter r, LofOptions o, ILogger<LofEventFlusher> log) { _r = r; _o = o; _log = log; }
    protected override async Task ExecuteAsync(CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            try { await Task.Delay(TimeSpan.FromSeconds(5), stop).ConfigureAwait(false); if (_o.Client is not null) await _r.FlushAsync(_o.Client, 100, stop).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            catch (Exception e) { _log.LogWarning("lof event flush failed: {Type}", e.GetType().Name); }
        }
    }
}

public sealed class LofMiddleware
{
    public const string RequestIdHeader = "LOF-Request-Id";
    public const string DecisionItemKey = "lof.decision";
    public const string BundleDecisionItemKey = "lof.bundle";

    private readonly RequestDelegate _next;
    private readonly LofOptions _o;
    private readonly LofEventReporter _reporter;
    private readonly ILogger<LofMiddleware> _log;

    public LofMiddleware(RequestDelegate next, LofOptions options, LofEventReporter reporter, ILogger<LofMiddleware> log)
    {
        _next = next; _o = options; _reporter = reporter; _log = log;
    }

    public async Task InvokeAsync(HttpContext ctx)
    {
        var requestId = BundleEvaluator.NewRequestId();
        ctx.Response.Headers[RequestIdHeader] = requestId;
        if (_o.AddSecurityHeaders)
        {
            var sh = SecurityHeaderBuilder.Secure(_o.Headers);
            ctx.Items["lof.csp_nonce"] = sh.CspNonce;
            ctx.Response.OnStarting(() =>
            {
                foreach (var kv in sh.Headers) ctx.Response.Headers[kv.Key] = kv.Value;
                return Task.CompletedTask;
            });
        }
        if (_o.ReportProbeEvents) ctx.Response.OnCompleted(() =>
        {
            _reporter.Enqueue(ctx.Connection.RemoteIpAddress?.ToString() ?? "", ctx.Request.Path.Value ?? "/", ctx.Response.StatusCode,
                ctx.Request.Headers.UserAgent.ToString(), DateTimeOffset.UtcNow);
            return Task.CompletedTask;
        });

        // 1. size limit
        if (ctx.Request.ContentLength is { } len && len > _o.MaxBodyBytes)
        {
            await Reject(ctx, 413, "body_too_large", requestId); return;
        }

        // 2. bundle (routes, bans, geo/ip rules, rate, challenge)
        string? assessEvent = null;
        if (_o.Bundle is not null)
        {
            BundleEvaluator? ev = null;
            try { ev = await _o.Bundle.GetAsync(ctx.RequestAborted).ConfigureAwait(false); }
            catch (Exception e) when (e is not OperationCanceledException) { _log.LogWarning("lof bundle unavailable: {Type}", e.GetType().Name); }
            if (ev is null && !_o.FailOpen) { await Reject(ctx, 503, "policy_unavailable", requestId); return; }
            if (ev is not null)
            {
                var d = ev.Evaluate(BuildRequest(ctx)) with { RequestId = requestId };
                ctx.Items[BundleDecisionItemKey] = d;
                switch (d.Action)
                {
                    case GuardAction.Block: await Reject(ctx, 403, d.Reason, requestId); return;
                    case GuardAction.Tarpit: await Task.Delay(2000, ctx.RequestAborted).ConfigureAwait(false); await Reject(ctx, 403, d.Reason, requestId); return;
                    case GuardAction.RateLimited:
                        ctx.Response.Headers["Retry-After"] = d.RetryAfterSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
                        await Reject(ctx, 429, d.Reason, requestId); return;
                    case GuardAction.Challenge:
                        ctx.Response.Headers["LOF-Challenge"] = "required";
                        await Reject(ctx, 401, d.Reason, requestId); return;
                }
                assessEvent = d.AssessEvent;
            }
        }

        // 3. WAF (path + query; JSON body when small)
        if (_o.Waf is { } waf && _o.Bundle is null)
        {
            var r = waf.Inspect(ctx.Request.Path.Value, ctx.Request.QueryString.Value, null, ctx.Request.ContentLength ?? 0);
            ctx.Items["lof.waf"] = r;
            if (r.Block) { await Reject(ctx, 403, "waf_blocked", requestId); return; }
        }

        // 4. CSRF on unsafe methods
        if (_o.CsrfSessionId is not null && _o.CsrfSecret is not null && !HttpMethods.IsGet(ctx.Request.Method) &&
            !HttpMethods.IsHead(ctx.Request.Method) && !HttpMethods.IsOptions(ctx.Request.Method))
        {
            var sid = _o.CsrfSessionId(ctx);
            var header = ctx.Request.Headers[_o.CsrfHeader].ToString();
            var cookie = ctx.Request.Cookies[_o.CsrfCookie];
            if (sid is not null && !Csrf.VerifyDoubleSubmit(sid, _o.CsrfSecret, cookie, header))
            {
                await Reject(ctx, 403, "csrf_failed", requestId); return;
            }
        }

        // 5. assess on money routes
        if (assessEvent is not null && _o.Client is not null && _o.AssessRequestFactory is not null)
        {
            var req = _o.AssessRequestFactory(ctx, assessEvent);
            if (req is not null)
            {
                JsonObject? result = null;
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ctx.RequestAborted);
                cts.CancelAfter(_o.AssessTimeout);
                try { result = await _o.Client.AssessAsync(req, null, cts.Token).ConfigureAwait(false); }
                catch (Exception e) when (e is LofException or HttpRequestException or OperationCanceledException && !ctx.RequestAborted.IsCancellationRequested)
                {
                    _log.LogWarning("lof assess failed ({Type}); fail-{Mode}", e.GetType().Name, _o.FailOpen ? "open" : "closed");
                    if (!_o.FailOpen) { await Reject(ctx, 503, "assess_unavailable", requestId); return; }
                }
                if (result is not null)
                {
                    ctx.Items[DecisionItemKey] = result;
                    var decision = result["decision"] is JsonValue dv && dv.TryGetValue<string>(out var ds) ? ds : "allow";
                    if (decision == "deny") { await Reject(ctx, 403, "denied", requestId); return; }
                    if (decision == "step_up") { ctx.Response.Headers["LOF-Step-Up"] = "required"; await Reject(ctx, 401, "step_up_required", requestId); return; }
                    if (decision == "review" && _o.BlockOnReview) { await Reject(ctx, 403, "under_review", requestId); return; }
                }
            }
        }
        await _next(ctx).ConfigureAwait(false);
    }

    private BundleRequest BuildRequest(HttpContext ctx) => new()
    {
        Method = ctx.Request.Method,
        Path = ctx.Request.Path.Value ?? "/",
        Ip = ctx.Connection.RemoteIpAddress?.ToString() ?? "",
        UserAgent = ctx.Request.Headers.UserAgent.ToString(),
        AgentClass = _o.AgentClassifier?.Invoke(ctx),
        AccountRef = _o.AccountRef?.Invoke(ctx),
        BodyBytes = ctx.Request.ContentLength ?? 0,
        QueryString = ctx.Request.QueryString.Value,
        ChallengePassed = ctx.Request.Headers.ContainsKey("LOF-Challenge-Token"),
    };

    private static async Task Reject(HttpContext ctx, int status, string code, string requestId)
    {
        ctx.Response.StatusCode = status;
        ctx.Response.ContentType = "application/json";
        var body = new JsonObject { ["error"] = new JsonObject { ["code"] = code, ["message"] = "request refused" }, ["request_id"] = requestId };
        await ctx.Response.WriteAsync(body.ToJsonString(), Encoding.UTF8).ConfigureAwait(false);
    }
}

public static class LofServiceExtensions
{
    public static IServiceCollection AddLof(this IServiceCollection services, Action<LofOptions> configure)
    {
        var o = new LofOptions();
        configure(o);
        services.AddSingleton(o);
        services.AddSingleton<LofEventReporter>();
        if (o.ReportProbeEvents && o.Client is not null) services.AddHostedService<LofEventFlusher>();
        return services;
    }

    public static IApplicationBuilder UseLof(this IApplicationBuilder app) => app.UseMiddleware<LofMiddleware>();
}
