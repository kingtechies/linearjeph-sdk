using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace LinearJeph.Lof;

/// <summary>
/// Server-side client for the LOF API (v1 section 3 and the v2 areas). Use a <c>ljk_</c> key with scope <c>lof</c>
/// (<c>lof_vault</c> for detokenize). Never ship this class or the key in a browser or mobile app.
/// Every write sends an Idempotency-Key, generated once per logical call and reused across retries.
/// GETs and writes are retried on 429, 5xx and network errors with exponential backoff, honouring Retry-After.
/// </summary>
public sealed class LofClient : IDisposable
{
    public const string DefaultBaseUrl = "https://linearjeph.cc";
    public const string Version = "1.1.0";

    private readonly string _apiKey;
    private readonly string _baseUrl;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;

    public int MaxRetries { get; set; } = 3;
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(15);
    public TimeSpan BaseDelay { get; set; } = TimeSpan.FromMilliseconds(250);
    /// <summary>Replaceable for tests so retries do not really sleep.</summary>
    public Func<TimeSpan, CancellationToken, Task> Sleeper { get; set; } = (d, ct) => Task.Delay(d, ct);

    public CasesApi Cases { get; }
    public ReportsApi Reports { get; }
    public WebhooksApi Webhooks { get; }
    public ScreenListsApi ScreenLists { get; }
    public VaultApi Vault { get; }
    public AuditApi Audit { get; }
    public RulesApi Rules { get; }
    public BotApi Bot { get; }
    public NetApi Net { get; }
    public EdgeApi Edge { get; }
    public AiApi Ai { get; }

    public LofClient(string apiKey, string? baseUrl = null, HttpClient? http = null)
    {
        if (string.IsNullOrWhiteSpace(apiKey)) throw new ArgumentException("api key required (LJ_API_KEY)");
        var b = string.IsNullOrWhiteSpace(baseUrl) ? DefaultBaseUrl : baseUrl.Trim();
        b = b.TrimEnd('/');
        if (!Uri.TryCreate(b, UriKind.Absolute, out var u)) throw new ArgumentException("base url is not a valid URL");
        var local = u.Host is "localhost" or "127.0.0.1" or "[::1]" or "::1";
        if (u.Scheme != "https" && !(local && u.Scheme == "http"))
            throw new ArgumentException("base url must be https (http is allowed for localhost only)");
        _apiKey = apiKey.Trim();
        _baseUrl = b;
        _ownsHttp = http is null;
        _http = http ?? new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = System.Threading.Timeout.InfiniteTimeSpan };
        Cases = new CasesApi(this); Reports = new ReportsApi(this); Webhooks = new WebhooksApi(this);
        ScreenLists = new ScreenListsApi(this); Vault = new VaultApi(this); Audit = new AuditApi(this);
        Rules = new RulesApi(this); Bot = new BotApi(this); Net = new NetApi(this); Edge = new EdgeApi(this); Ai = new AiApi(this);
    }

    /// <summary>Reads LJ_API_KEY and optional LJ_BASE_URL.</summary>
    public static LofClient FromEnv() =>
        new(Environment.GetEnvironmentVariable("LJ_API_KEY") ?? "", Environment.GetEnvironmentVariable("LJ_BASE_URL"));

    public void Dispose() { if (_ownsHttp) _http.Dispose(); }

    // ---- v1 section 3 ----

    public Task<JsonObject> StatusAsync(CancellationToken ct = default) => GetAsync("status", ct);
    public Task<JsonObject> OverviewAsync(CancellationToken ct = default) => GetAsync("overview", ct);

    /// <summary>The Idempotency-Key defaults to the request's event_id.</summary>
    public Task<JsonObject> AssessAsync(JsonObject request, string? idempotencyKey = null, CancellationToken ct = default) =>
        WriteAsync(HttpMethod.Post, "assess", request, idempotencyKey ?? Str(request, "event_id"), ct);

    /// <summary>outcome: fraud, legit, chargeback or mule.</summary>
    public Task<JsonObject> OutcomeAsync(string assessmentId, string outcome, string? idempotencyKey = null, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(assessmentId)) throw new ArgumentException("assessment id required");
        return WriteAsync(HttpMethod.Post, $"assessments/{Esc(assessmentId)}/outcome", new JsonObject { ["outcome"] = outcome }, idempotencyKey, ct);
    }

    public Task<JsonObject> AssessmentsAsync(string? decision = null, string? ev = null, int limit = 0, int offset = 0, CancellationToken ct = default) =>
        GetAsync("assessments" + Query(("decision", decision), ("event", ev), ("limit", limit > 0 ? limit.ToString() : null), ("offset", offset > 0 ? offset.ToString() : null)), ct);

    /// <summary>identifiers: [{kind, token}]. ips: raw IP strings. Never send raw BVN, phone or email.</summary>
    public Task<JsonObject> CheckAsync(IEnumerable<(string Kind, string Token)> identifiers, IEnumerable<string>? ips = null, CancellationToken ct = default)
    {
        var ids = new JsonArray();
        foreach (var (k, t) in identifiers)
        {
            if (!Identifiers.IsToken(t)) throw new ArgumentException("identifier must be a lofh1_ token, never a raw value");
            ids.Add(new JsonObject { ["kind"] = k, ["token"] = t });
        }
        var body = new JsonObject { ["identifiers"] = ids, ["ips"] = new JsonArray((ips ?? Array.Empty<string>()).Select(x => (JsonNode?)JsonValue.Create(x)).ToArray()) };
        return WriteAsync(HttpMethod.Post, "consortium/check", body, null, ct);
    }

    public Task<JsonObject> ReportAsync(JsonObject report, string? idempotencyKey = null, CancellationToken ct = default) =>
        WriteAsync(HttpMethod.Post, "consortium/reports", report, idempotencyKey, ct);
    public Task<JsonObject> ReportsListAsync(CancellationToken ct = default) => GetAsync("consortium/reports", ct);
    public Task<JsonObject> PolicyGetAsync(CancellationToken ct = default) => GetAsync("policy", ct);
    public Task<JsonObject> PolicyPutAsync(JsonObject policy, CancellationToken ct = default) => WriteAsync(HttpMethod.Put, "policy", policy, null, ct);
    public Task<JsonObject> PostureAsync(JsonObject manifest, CancellationToken ct = default) => WriteAsync(HttpMethod.Post, "posture", manifest, null, ct);
    public Task<JsonObject> PostureLatestAsync(CancellationToken ct = default) => GetAsync("posture", ct);
    public Task<JsonObject> LedgerSnapshotAsync(JsonObject snapshot, string? idempotencyKey = null, CancellationToken ct = default) =>
        WriteAsync(HttpMethod.Post, "ledger/snapshots", snapshot, idempotencyKey, ct);
    /// <summary>The reference doubles as the default idempotency key.</summary>
    public Task<JsonObject> SweepAsync(JsonObject sweep, string? idempotencyKey = null, CancellationToken ct = default) =>
        WriteAsync(HttpMethod.Post, "ledger/sweeps", sweep, idempotencyKey ?? Str(sweep, "reference"), ct);
    public Task<JsonObject> LedgerAsync(CancellationToken ct = default) => GetAsync("ledger", ct);
    /// <summary>Public endpoint (5/hour/IP): a person contests a consortium listing.</summary>
    public Task<JsonObject> ContestAsync(string kind, string value, string email, string statement, CancellationToken ct = default) =>
        WriteAsync(HttpMethod.Post, "contest", new JsonObject { ["kind"] = kind, ["value"] = value, ["email"] = email, ["statement"] = statement }, null, ct);

    // ---- v2 top level ----

    /// <summary>Sanctions screening (section B).</summary>
    public Task<JsonObject> ScreenAsync(string name, string kind = "person", string? dob = null, string? country = null, int? threshold = null, CancellationToken ct = default)
    {
        var b = new JsonObject { ["name"] = name, ["kind"] = kind };
        if (dob is not null) b["dob"] = dob;
        if (country is not null) b["country"] = country;
        if (threshold is not null) b["threshold"] = threshold;
        return WriteAsync(HttpMethod.Post, "screen", b, null, ct);
    }
    public Task<JsonObject> ScreenStatusAsync(CancellationToken ct = default) => GetAsync("screen/status", ct);

    // ---- transport ----

    internal static string Esc(string s) => Uri.EscapeDataString(s);

    internal static string Query(params (string K, string? V)[] kv)
    {
        var parts = kv.Where(p => !string.IsNullOrEmpty(p.V)).Select(p => Esc(p.K) + "=" + Esc(p.V!)).ToList();
        return parts.Count == 0 ? "" : "?" + string.Join('&', parts);
    }

    private static string? Str(JsonObject o, string key) =>
        o?[key] is JsonValue v && v.TryGetValue<string>(out var s) && s.Length > 0 ? s : null;

    internal Task<JsonObject> GetAsync(string path, CancellationToken ct = default) => CallAsync(HttpMethod.Get, path, null, null, ct);

    internal Task<JsonObject> WriteAsync(HttpMethod method, string path, JsonNode? body, string? idempotencyKey, CancellationToken ct = default)
    {
        var key = string.IsNullOrEmpty(idempotencyKey) ? Guid.NewGuid().ToString() : idempotencyKey;
        return CallAsync(method, path, body ?? new JsonObject(), key, ct);
    }

    /// <summary>Generic call for any path under /api/v1/lof/. Returns the JSON object body.</summary>
    public async Task<JsonObject> CallAsync(HttpMethod method, string path, JsonNode? body, string? idempotencyKey, CancellationToken ct = default)
    {
        var raw = await SendAsync(method, path, body, idempotencyKey, null, ct).ConfigureAwait(false);
        return ParseBody(raw.Body);
    }

    /// <summary>Calls the API and returns the raw text body (CSV, XML, JSON lines).</summary>
    public async Task<string> CallTextAsync(HttpMethod method, string path, CancellationToken ct = default) =>
        (await SendAsync(method, path, null, null, null, ct).ConfigureAwait(false)).Body;

    internal sealed record RawResponse(int Status, string Body, string? ETag);

    internal async Task<RawResponse> SendAsync(HttpMethod method, string path, JsonNode? body, string? idemKey, string? ifNoneMatch, CancellationToken ct, bool allow304 = false)
    {
        string? payload = null;
        if (body is not null)
        {
            MoneyGuard.AssertNoFloatMoney(body);
            payload = body.ToJsonString();
        }
        var uri = new Uri(_baseUrl + "/api/v1/lof/" + path.TrimStart('/'));
        var attempt = 0;
        while (true)
        {
            using var req = new HttpRequestMessage(method, uri);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _apiKey);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            req.Headers.UserAgent.ParseAdd("linearjeph-lof-dotnet/" + Version);
            if (idemKey is not null) req.Headers.TryAddWithoutValidation("Idempotency-Key", idemKey);
            if (ifNoneMatch is not null) req.Headers.TryAddWithoutValidation("If-None-Match", ifNoneMatch);
            if (payload is not null) req.Content = new StringContent(payload, Encoding.UTF8, "application/json");

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(Timeout);
            HttpResponseMessage res;
            string text;
            try
            {
                res = await _http.SendAsync(req, HttpCompletionOption.ResponseContentRead, cts.Token).ConfigureAwait(false);
                text = await res.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException or OperationCanceledException && !ct.IsCancellationRequested)
            {
                if (attempt < MaxRetries)
                {
                    await Sleeper(Delay(attempt++, null), ct).ConfigureAwait(false);
                    continue;
                }
                throw new LofException("request failed: " + e.GetType().Name, e);
            }
            using (res)
            {
                var code = (int)res.StatusCode;
                if (code is >= 200 and < 300 || (allow304 && code == 304))
                    return new RawResponse(code, text, res.Headers.ETag?.Tag);
                if ((code == 429 || code >= 500) && attempt < MaxRetries)
                {
                    var ra = res.Headers.TryGetValues("Retry-After", out var v) ? v.FirstOrDefault() : null;
                    await Sleeper(Delay(attempt++, ra), ct).ConfigureAwait(false);
                    continue;
                }
                throw ToError(code, text);
            }
        }
    }

    private TimeSpan Delay(int attempt, string? retryAfter)
    {
        if (retryAfter is not null && long.TryParse(retryAfter.Trim(), out var s) && s >= 0)
            return TimeSpan.FromSeconds(Math.Min(s, 30));
        var baseMs = (long)BaseDelay.TotalMilliseconds << Math.Min(attempt, 6);
        var capped = Math.Min(baseMs, 8000);
        return TimeSpan.FromMilliseconds(capped / 2 + Random.Shared.NextInt64(capped / 2 + 1));
    }

    private static JsonObject ParseBody(string body)
    {
        if (string.IsNullOrWhiteSpace(body)) return new JsonObject();
        try { return JsonNode.Parse(body) as JsonObject ?? throw new LofException(0, "bad_response", "response was not a JSON object"); }
        catch (JsonException) { throw new LofException(0, "bad_response", "response was not a JSON object"); }
    }

    private static LofException ToError(int status, string body)
    {
        var code = "http_" + status;
        var message = "request failed with status " + status;
        try
        {
            if (JsonNode.Parse(body) is JsonObject o && o["error"] is JsonObject e)
            {
                if (e["code"] is JsonValue c && c.TryGetValue<string>(out var cs)) code = cs;
                if (e["message"] is JsonValue m && m.TryGetValue<string>(out var ms)) message = ms;
            }
        }
        catch (JsonException) { /* keep generic */ }
        return new LofException(status, code, message);
    }

    // ---- v2 sub-clients ----

    public sealed class CasesApi
    {
        private readonly LofClient _c; internal CasesApi(LofClient c) => _c = c;
        public Task<JsonObject> ListAsync(string? status = null, int limit = 0, int offset = 0, CancellationToken ct = default) =>
            _c.GetAsync("cases" + Query(("status", status), ("limit", limit > 0 ? limit.ToString() : null), ("offset", offset > 0 ? offset.ToString() : null)), ct);
        public Task<JsonObject> GetAsync(string id, CancellationToken ct = default) => _c.GetAsync("cases/" + Esc(id), ct);
        public Task<JsonObject> AssignAsync(string id, string assigneeEmail, CancellationToken ct = default) =>
            _c.WriteAsync(HttpMethod.Post, $"cases/{Esc(id)}/assign", new JsonObject { ["assignee_email"] = assigneeEmail }, null, ct);
        public Task<JsonObject> NoteAsync(string id, string text, CancellationToken ct = default) =>
            _c.WriteAsync(HttpMethod.Post, $"cases/{Esc(id)}/notes", new JsonObject { ["text"] = text }, null, ct);
        /// <summary>resolution: confirmed_fraud, false_positive or escalated.</summary>
        public Task<JsonObject> ResolveAsync(string id, string resolution, string? note = null, bool reportToConsortium = false, string? category = null, CancellationToken ct = default)
        {
            var b = new JsonObject { ["resolution"] = resolution };
            if (note is not null) b["note"] = note;
            if (reportToConsortium) b["report_to_consortium"] = true;
            if (category is not null) b["category"] = category;
            return _c.WriteAsync(HttpMethod.Post, $"cases/{Esc(id)}/resolve", b, null, ct);
        }
    }

    public sealed class ReportsApi
    {
        private readonly LofClient _c; internal ReportsApi(LofClient c) => _c = c;
        /// <summary>Suspicious transaction report DRAFT. Submit it through your own goAML account; LOF never files.</summary>
        public Task<JsonObject> StrAsync(IEnumerable<string> caseIds, string narrative, CancellationToken ct = default) =>
            _c.WriteAsync(HttpMethod.Post, "reports/str", new JsonObject { ["case_ids"] = new JsonArray(caseIds.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray()), ["narrative"] = narrative }, null, ct);
        public Task<JsonObject> CtrAsync(string from, string to, CancellationToken ct = default) =>
            _c.WriteAsync(HttpMethod.Post, "reports/ctr", new JsonObject { ["from"] = from, ["to"] = to }, null, ct);
        public Task<JsonObject> ListAsync(CancellationToken ct = default) => _c.GetAsync("reports", ct);
        /// <summary>format: json, csv or xml. Returns the raw text.</summary>
        public Task<string> DownloadAsync(string id, string format = "json", CancellationToken ct = default) =>
            _c.CallTextAsync(HttpMethod.Get, $"reports/{Esc(id)}/download" + Query(("format", format)), ct);
    }

    public sealed class WebhooksApi
    {
        private readonly LofClient _c; internal WebhooksApi(LofClient c) => _c = c;
        public Task<JsonObject> ListAsync(CancellationToken ct = default) => _c.GetAsync("webhooks", ct);
        /// <summary>The whsec_ secret is returned once.</summary>
        public Task<JsonObject> CreateAsync(string url, IEnumerable<string> events, CancellationToken ct = default) =>
            _c.WriteAsync(HttpMethod.Post, "webhooks", new JsonObject { ["url"] = url, ["events"] = new JsonArray(events.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray()) }, null, ct);
        public Task<JsonObject> DeleteAsync(string id, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Delete, "webhooks/" + Esc(id), null, null, ct);
        public Task<JsonObject> TestAsync(string id, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Post, $"webhooks/{Esc(id)}/test", null, null, ct);
        public Task<JsonObject> DeliveriesAsync(string id, CancellationToken ct = default) => _c.GetAsync($"webhooks/{Esc(id)}/deliveries", ct);
        /// <summary>Alias of <see cref="LofCrypto.VerifyWebhook"/> for the LOF-Signature header.</summary>
        public static bool Verify(string secret, string body, string header, long nowUnix, long toleranceS = 300) =>
            LofCrypto.VerifyWebhook(secret, body, header, nowUnix, toleranceS);
    }

    public sealed class ScreenListsApi
    {
        private readonly LofClient _c; internal ScreenListsApi(LofClient c) => _c = c;
        public Task<JsonObject> ListAsync(CancellationToken ct = default) => _c.GetAsync("screen/lists", ct);
        public Task<JsonObject> CreateAsync(string name, JsonArray entries, CancellationToken ct = default) =>
            _c.WriteAsync(HttpMethod.Post, "screen/lists", new JsonObject { ["name"] = name, ["entries"] = entries }, null, ct);
        public Task<JsonObject> DeleteAsync(string id, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Delete, "screen/lists/" + Esc(id), null, null, ct);
    }

    public sealed class VaultApi
    {
        private readonly LofClient _c; internal VaultApi(LofClient c) => _c = c;
        /// <summary>Card numbers are refused server side (PCI scope).</summary>
        public Task<JsonObject> TokenizeAsync(string kind, string value, CancellationToken ct = default) =>
            _c.WriteAsync(HttpMethod.Post, "vault/tokenize", new JsonObject { ["kind"] = kind, ["value"] = value }, null, ct);
        /// <summary>Needs an API key with scope lof_vault. The reason is audited.</summary>
        public Task<JsonObject> DetokenizeAsync(string token, string reason, CancellationToken ct = default) =>
            _c.WriteAsync(HttpMethod.Post, "vault/detokenize", new JsonObject { ["token"] = token, ["reason"] = reason }, null, ct);
        public Task<JsonObject> DeleteAsync(string token, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Delete, "vault/" + Esc(token), null, null, ct);
        public Task<JsonObject> RotateAsync(CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Post, "vault/rotate", null, null, ct);
        public Task<JsonObject> StatsAsync(CancellationToken ct = default) => _c.GetAsync("vault/stats", ct);
    }

    public sealed class AuditApi
    {
        private readonly LofClient _c; internal AuditApi(LofClient c) => _c = c;
        public Task<JsonObject> AppendAsync(string actor, string action, string target, JsonObject? data = null, string? at = null, CancellationToken ct = default)
        {
            var b = new JsonObject { ["actor"] = actor, ["action"] = action, ["target"] = target, ["data"] = data ?? new JsonObject() };
            if (at is not null) b["at"] = at;
            return _c.WriteAsync(HttpMethod.Post, "audit/events", b, null, ct);
        }
        public Task<JsonObject> ListAsync(long fromSeq = 0, int limit = 0, CancellationToken ct = default) =>
            _c.GetAsync("audit/events" + Query(("from_seq", fromSeq > 0 ? fromSeq.ToString() : null), ("limit", limit > 0 ? limit.ToString() : null)), ct);
        public Task<JsonObject> VerifyAsync(CancellationToken ct = default) => _c.GetAsync("audit/verify", ct);
        /// <summary>JSON lines.</summary>
        public Task<string> ExportAsync(long fromSeq = 0, CancellationToken ct = default) =>
            _c.CallTextAsync(HttpMethod.Get, "audit/export" + Query(("from_seq", fromSeq > 0 ? fromSeq.ToString() : null)), ct);
        /// <summary>Local chain verification. Recomputes every hash; no network.</summary>
        public static AuditChain.VerifyResult VerifyChain(IEnumerable<JsonNode> events) => AuditChain.VerifyChain(events);
    }

    public sealed class RulesApi
    {
        private readonly LofClient _c; internal RulesApi(LofClient c) => _c = c;
        public Task<JsonObject> ListAsync(CancellationToken ct = default) => _c.GetAsync("rules", ct);
        public Task<JsonObject> CreateAsync(JsonObject rule, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Post, "rules", rule, null, ct);
        public Task<JsonObject> UpdateAsync(string id, JsonObject rule, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Put, "rules/" + Esc(id), rule, null, ct);
        public Task<JsonObject> DeleteAsync(string id, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Delete, "rules/" + Esc(id), null, null, ct);
        public Task<JsonObject> TestAsync(JsonObject rule, JsonObject request, CancellationToken ct = default) =>
            _c.WriteAsync(HttpMethod.Post, "rules/test", new JsonObject { ["rule"] = rule, ["request"] = request }, null, ct);
    }

    public sealed class BotApi
    {
        private readonly LofClient _c; internal BotApi(LofClient c) => _c = c;
        public Task<JsonObject> SiteKeysAsync(CancellationToken ct = default) => _c.GetAsync("bot/sitekeys", ct);
        public Task<JsonObject> CreateSiteKeyAsync(string name, IEnumerable<string> origins, CancellationToken ct = default) =>
            _c.WriteAsync(HttpMethod.Post, "bot/sitekeys", new JsonObject { ["name"] = name, ["origins"] = new JsonArray(origins.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray()) }, null, ct);
        public Task<JsonObject> DeleteSiteKeyAsync(string id, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Delete, "bot/sitekeys/" + Esc(id), null, null, ct);
        /// <summary>Verifies a lofc_ pass token from the browser module. Tokens are single use.</summary>
        public Task<JsonObject> VerifyAsync(string token, string? ip = null, string? userAgent = null, CancellationToken ct = default)
        {
            var b = new JsonObject { ["token"] = token };
            if (ip is not null) b["ip"] = ip;
            if (userAgent is not null) b["user_agent"] = userAgent;
            return _c.WriteAsync(HttpMethod.Post, "bot/verify", b, null, ct);
        }
        public Task<JsonObject> ClassifyAsync(JsonObject request, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Post, "bot/classify", request, null, ct);
        public Task<JsonObject> OverviewAsync(CancellationToken ct = default) => _c.GetAsync("bot/overview", ct);
        public Task<JsonObject> SurgeAsync(CancellationToken ct = default) => _c.GetAsync("bot/surge", ct);
    }

    public sealed class NetApi
    {
        private readonly LofClient _c; internal NetApi(LofClient c) => _c = c;
        public Task<JsonObject> LookupAsync(IEnumerable<string> ips, CancellationToken ct = default) =>
            _c.WriteAsync(HttpMethod.Post, "net/lookup", new JsonObject { ["ips"] = new JsonArray(ips.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray()) }, null, ct);
        public Task<JsonObject> ObserveAsync(JsonObject observation, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Post, "net/observe", observation, null, ct);
        public Task<JsonObject> GraphAsync(string? accountRef = null, string? ip = null, string? device = null, int hours = 24, CancellationToken ct = default) =>
            _c.GetAsync("net/graph" + Query(("account_ref", accountRef), ("ip", ip), ("device", device), ("hours", hours.ToString())), ct);
        public Task<JsonObject> OverviewAsync(CancellationToken ct = default) => _c.GetAsync("net/overview", ct);
        public Task<JsonObject> IndicatorsAsync(CancellationToken ct = default) => _c.GetAsync("net/indicators", ct);
        public Task<JsonObject> AddIndicatorAsync(JsonObject indicator, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Post, "net/indicators", indicator, null, ct);
        public Task<JsonObject> RoutesAsync(CancellationToken ct = default) => _c.GetAsync("net/routes", ct);
        public Task<JsonObject> CreateRouteAsync(JsonObject route, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Post, "net/routes", route, null, ct);
        public Task<JsonObject> UpdateRouteAsync(string id, JsonObject route, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Put, "net/routes/" + Esc(id), route, null, ct);
        public Task<JsonObject> DeleteRouteAsync(string id, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Delete, "net/routes/" + Esc(id), null, null, ct);
        /// <summary>Returns the bundle key once (lofbk_...). Keep it in a secret store.</summary>
        public Task<JsonObject> CreateBundleKeyAsync(CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Post, "net/bundle-key", null, null, ct);
        public Task<JsonObject> EventsAsync(JsonArray events, CancellationToken ct = default) =>
            _c.WriteAsync(HttpMethod.Post, "net/events", new JsonObject { ["events"] = events }, null, ct);
        public Task<JsonObject> BlocksAsync(CancellationToken ct = default) => _c.GetAsync("net/blocks", ct);
        public Task<JsonObject> LiftBlockAsync(string id, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Delete, "net/blocks/" + Esc(id), null, null, ct);
        public Task<JsonObject> BansAsync(CancellationToken ct = default) => _c.GetAsync("net/bans", ct);
        public Task<JsonObject> CreateBanAsync(JsonObject ban, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Post, "net/bans", ban, null, ct);
        public Task<JsonObject> DeleteBanAsync(string id, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Delete, "net/bans/" + Esc(id), null, null, ct);

        /// <summary>Fetches the signed bundle with ETag revalidation. Returns (null, etag) on 304.</summary>
        public async Task<(JsonObject? Bundle, string? ETag)> PolicyBundleAsync(string? etag = null, CancellationToken ct = default)
        {
            var r = await _c.SendAsync(HttpMethod.Get, "net/policy-bundle", null, null, etag, ct, allow304: true).ConfigureAwait(false);
            return r.Status == 304 ? (null, etag) : (ParseBody(r.Body), r.ETag);
        }
    }

    public sealed class EdgeApi
    {
        private readonly LofClient _c; internal EdgeApi(LofClient c) => _c = c;
        public Task<JsonObject> DomainsAsync(CancellationToken ct = default) => _c.GetAsync("edge/domains", ct);
        public Task<JsonObject> AddDomainAsync(string hostname, CancellationToken ct = default) =>
            _c.WriteAsync(HttpMethod.Post, "edge/domains", new JsonObject { ["hostname"] = hostname }, null, ct);
        public Task<JsonObject> DomainAsync(string id, CancellationToken ct = default) => _c.GetAsync("edge/domains/" + Esc(id), ct);
        public Task<JsonObject> DeleteDomainAsync(string id, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Delete, "edge/domains/" + Esc(id), null, null, ct);
        public Task<JsonObject> VerifyDomainAsync(string id, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Post, $"edge/domains/{Esc(id)}/verify", null, null, ct);
        public Task<JsonObject> CheckDomainAsync(string id, CancellationToken ct = default) => _c.WriteAsync(HttpMethod.Post, $"edge/domains/{Esc(id)}/check", null, null, ct);
        public Task<JsonObject> OverviewAsync(CancellationToken ct = default) => _c.GetAsync("edge/overview", ct);
    }

    public sealed class AiApi
    {
        private readonly LofClient _c; internal AiApi(LofClient c) => _c = c;
        /// <summary>direction: input or output.</summary>
        public Task<JsonObject> InspectAsync(string direction, string text, JsonObject? context = null, CancellationToken ct = default)
        {
            var b = new JsonObject { ["direction"] = direction, ["text"] = text };
            if (context is not null) b["context"] = context;
            return _c.WriteAsync(HttpMethod.Post, "ai/inspect", b, null, ct);
        }
        public Task<JsonObject> ToolGuardAsync(string tool, JsonObject args, string userRef, JsonObject? policy = null, CancellationToken ct = default)
        {
            var b = new JsonObject { ["tool"] = tool, ["args"] = args, ["user_ref"] = userRef };
            if (policy is not null) b["policy"] = policy;
            return _c.WriteAsync(HttpMethod.Post, "ai/tool-guard", b, null, ct);
        }
        public Task<JsonObject> OverviewAsync(CancellationToken ct = default) => _c.GetAsync("ai/overview", ct);
    }
}
