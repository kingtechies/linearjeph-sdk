using System.Globalization;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using LinearJeph.Lof;

namespace LinearJeph.Prophecy;

/// <summary>
/// Server-side client for Prophecy: report, refresh, live and the oracle tools. It uses a project secret key
/// (<c>ljp_sk_...</c>). Never ship this class or the key in a browser, mobile or desktop app; it refuses to start on
/// Android, iOS and in a browser.
/// Errors are <see cref="LofException"/> (Status, Code, Message) and never contain the key or your input. Requests are
/// retried on 429, 5xx and network errors with exponential backoff, honouring Retry-After.
/// </summary>
public sealed class ProphecyClient : IDisposable
{
    public const string DefaultBaseUrl = "https://linearjeph.cc";
    public const string Version = "1.0.0";
    private const string ToolsPath = "oracle/tools";

    private static readonly JsonSerializerOptions Wire = new() { Converters = { new OffsetConverter(), new DateTimeWire() } };
    private static readonly JsonSerializerOptions Read = new(JsonSerializerDefaults.Web);

    private readonly string _secretKey;
    private readonly string _baseUrl;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;

    public int MaxRetries { get; set; } = 3;
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(15);
    public TimeSpan BaseDelay { get; set; } = TimeSpan.FromMilliseconds(250);
    /// <summary>Replaceable for tests so retries do not really sleep.</summary>
    public Func<TimeSpan, CancellationToken, Task> Sleeper { get; set; } = (d, ct) => Task.Delay(d, ct);

    public ProphecyClient(string secretKey, string? baseUrl = null, HttpClient? http = null)
    {
        if (OperatingSystem.IsAndroid() || OperatingSystem.IsIOS() || OperatingSystem.IsBrowser())
            throw new PlatformNotSupportedException("ProphecyClient is for servers only: a secret key must never ship in an app");
        if (string.IsNullOrWhiteSpace(secretKey)) throw new ArgumentException("secret key required (LINEARJEPH_SECRET_KEY)");
        var b = (string.IsNullOrWhiteSpace(baseUrl) ? DefaultBaseUrl : baseUrl.Trim()).TrimEnd('/');
        if (!Uri.TryCreate(b, UriKind.Absolute, out var u)) throw new ArgumentException("base url is not a valid URL");
        var local = u.Host is "localhost" or "127.0.0.1" or "[::1]" or "::1";
        if (u.Scheme != "https" && !(local && u.Scheme == "http"))
            throw new ArgumentException("base url must be https (http is allowed for localhost only)");
        _secretKey = secretKey.Trim();
        _baseUrl = b;
        _ownsHttp = http is null;
        _http = http ?? new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = System.Threading.Timeout.InfiniteTimeSpan };
    }

    /// <summary>Reads LINEARJEPH_SECRET_KEY and optional LINEARJEPH_ENDPOINT.</summary>
    public static ProphecyClient FromEnv() =>
        new(Environment.GetEnvironmentVariable("LINEARJEPH_SECRET_KEY") ?? "", Environment.GetEnvironmentVariable("LINEARJEPH_ENDPOINT"));

    public void Dispose() { if (_ownsHttp) _http.Dispose(); }

    /// <summary>Latest report; a section name (for example "revenue") narrows it.</summary>
    public Task<JsonObject> ReportAsync(string? section = null, CancellationToken ct = default) =>
        SendAsync(HttpMethod.Get, "sdk/report" + (string.IsNullOrEmpty(section) ? "" : "?section=" + Uri.EscapeDataString(section)), null, ct);

    /// <summary>Queues a new report build.</summary>
    public Task<JsonObject> RefreshAsync(CancellationToken ct = default) => SendAsync(HttpMethod.Post, "sdk/refresh", "{}", ct);

    /// <summary>Realtime counters.</summary>
    public Task<JsonObject> LiveAsync(CancellationToken ct = default) => SendAsync(HttpMethod.Get, "sdk/live", null, ct);

    /// <summary>The public tool catalogue: version, groups and tools. No key is sent.</summary>
    public Task<JsonObject> OracleToolsAsync(CancellationToken ct = default) => SendAsync(HttpMethod.Get, ToolsPath, null, ct);

    /// <summary>
    /// Runs any oracle tool (see <see cref="ToolKeys"/>), including ones added after this release. input is a dictionary,
    /// JsonObject or object with JSON property names; DateOnly is sent as a date, DateTimeOffset and DateTime as date and
    /// time. save keeps the result in the project's history.
    /// </summary>
    public async Task<OracleResult> OracleAsync(string tool, object? input = null, bool save = false, string? idempotencyKey = null, CancellationToken ct = default)
    {
        var node = input is null ? new JsonObject() : ToObject(input);
        var body = new JsonObject { ["tool"] = tool, ["input"] = node };
        if (save) body["save"] = true;
        var raw = await SendAsync(HttpMethod.Post, "sdk/oracle", body.ToJsonString(), ct, save ? Idempotency(idempotencyKey) : null).ConfigureAwait(false);
        try { return raw.Deserialize<OracleResult>(Read)! with { Raw = raw }; }
        catch (JsonException) { throw new LofException(0, "bad_response", "unexpected response"); }
    }

    /// <summary>A question in everyday words. The answer suggests the tools to use, or asks what you mean.</summary>
    public Task<OracleResult> AskAsync(string question, IEnumerable<string>? traditions = null, CancellationToken ct = default)
    {
        var input = new JsonObject { ["question"] = question };
        var list = traditions?.ToArray(); // never log or store this list
        if (list is { Length: > 0 }) input["traditions"] = JsonSerializer.SerializeToNode(list);
        return OracleAsync(ToolKeys.StartAsk, input, false, null, ct);
    }

    /// <summary>start.ask with a topic picked from start.topics, in place of a question.</summary>
    public Task<OracleResult> AskTopicAsync(string topic, CancellationToken ct = default) =>
        OracleAsync(ToolKeys.StartAsk, new JsonObject { ["topic"] = topic }, false, null, ct);

    /// <summary>The decision log: {decisions, max}. status: open, due, reviewed, dropped, or null for all.</summary>
    public Task<JsonObject> DecisionsAsync(string? status = null, CancellationToken ct = default) =>
        SendAsync(HttpMethod.Get, "sdk/decisions" + (string.IsNullOrEmpty(status) ? "" : "?status=" + Uri.EscapeDataString(status)), null, ct);

    /// <summary>
    /// Saves a forecast to check later: {decision, result}. Fields: title, metric, low, likely, high and optionally
    /// baseline, review_on (a DateOnly), probability (0-1), kill_value, note. The Idempotency-Key (yours, or a random
    /// one) is reused on retries.
    /// </summary>
    public Task<JsonObject> CreateDecisionAsync(IDictionary<string, object?> decision, string? idempotencyKey = null, CancellationToken ct = default) =>
        SendAsync(HttpMethod.Post, "sdk/decisions", DayFields(decision), ct, Idempotency(idempotencyKey));

    /// <summary>Changes actual, status (open, dropped, reviewed), review_on or note: {decision}.</summary>
    public Task<JsonObject> UpdateDecisionAsync(long id, IDictionary<string, object?> changes, CancellationToken ct = default) =>
        id < 1 ? throw new ArgumentException("decision id must be a positive whole number")
            : SendAsync(HttpMethod.Patch, "sdk/decisions/" + id.ToString(CultureInfo.InvariantCulture), DayFields(changes), ct);

    private static JsonObject ToObject(object input) =>
        JsonSerializer.SerializeToNode(input, input.GetType(), Wire) as JsonObject ?? throw new ArgumentException("input must be a JSON object");

    private static string DayFields(IDictionary<string, object?> fields)
    {
        var copy = new Dictionary<string, object?>(fields);
        if (copy.TryGetValue("review_on", out var day)) // a day, not a date and time
            copy["review_on"] = day switch { DateTimeOffset t => DateOnly.FromDateTime(t.DateTime), DateTime t => DateOnly.FromDateTime(t), _ => day };
        return ToObject(copy).ToJsonString();
    }

    private static string Idempotency(string? own)
    {
        if (own is null) return Guid.NewGuid().ToString();
        if (own.Length is < 1 or > 200 || own.Any(c => c is < '!' or > '~'))
            throw new ArgumentException("idempotency key must be 1 to 200 printable characters without spaces");
        return own;
    }

    private async Task<JsonObject> SendAsync(HttpMethod method, string path, string? payload, CancellationToken ct, string? idempotencyKey = null)
    {
        var uri = new Uri(_baseUrl + "/api/v1/prophecy/" + path);
        var attempt = 0;
        while (true)
        {
            using var req = new HttpRequestMessage(method, uri);
            if (path != ToolsPath) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _secretKey);
            if (idempotencyKey is not null) req.Headers.TryAddWithoutValidation("Idempotency-Key", idempotencyKey);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            req.Headers.UserAgent.ParseAdd("linearjeph-prophecy-dotnet/" + Version);
            if (payload is not null) req.Content = new StringContent(payload, Encoding.UTF8, "application/json");

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(Timeout);
            int status;
            string text;
            string? retryAfter;
            try
            {
                using var res = await _http.SendAsync(req, HttpCompletionOption.ResponseContentRead, cts.Token).ConfigureAwait(false);
                status = (int)res.StatusCode;
                text = await res.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
                retryAfter = res.Headers.TryGetValues("Retry-After", out var v) ? v.FirstOrDefault() : null;
            }
            catch (Exception e) when (e is HttpRequestException or IOException || (e is OperationCanceledException && !ct.IsCancellationRequested))
            {
                if (attempt < MaxRetries) { await Sleeper(Delay(attempt++, null), ct).ConfigureAwait(false); continue; }
                throw new LofException("request failed: " + e.GetType().Name, e);
            }
            if (status is >= 200 and < 300)
                return TryObject(text) ?? throw new LofException(0, "bad_response", "response was not a JSON object");
            if ((status == 429 || status >= 500) && attempt < MaxRetries)
            {
                await Sleeper(Delay(attempt++, retryAfter), ct).ConfigureAwait(false);
                continue;
            }
            var error = TryObject(text)?["error"] as JsonObject; // a raw body could repeat the input, so it is never shown
            throw new LofException(status, Str(error, "code") ?? "http_" + status, Str(error, "message") ?? "request failed with status " + status);
        }
    }

    private static string? Str(JsonObject? o, string key) => o?[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    private static JsonObject? TryObject(string text)
    {
        try { return JsonNode.Parse(text) as JsonObject; }
        catch (JsonException) { return null; }
    }

    private TimeSpan Delay(int attempt, string? retryAfter)
    {
        if (long.TryParse(retryAfter, out var s) && s >= 0) return TimeSpan.FromSeconds(Math.Min(s, 30));
        var capped = Math.Min(BaseDelay.TotalMilliseconds * (1 << Math.Min(attempt, 6)), 8000);
        return TimeSpan.FromMilliseconds(capped / 2 + Random.Shared.NextDouble() * (capped / 2));
    }

    private static string Iso(DateTimeOffset t) => t.ToString("yyyy-MM-dd'T'HH:mm:sszzz", CultureInfo.InvariantCulture);

    private sealed class OffsetConverter : JsonConverter<DateTimeOffset>
    {
        public override DateTimeOffset Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => r.GetDateTimeOffset();
        public override void Write(Utf8JsonWriter w, DateTimeOffset v, JsonSerializerOptions o) => w.WriteStringValue(Iso(v));
    }

    private sealed class DateTimeWire : JsonConverter<DateTime>
    {
        public override DateTime Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => r.GetDateTime();
        public override void Write(Utf8JsonWriter w, DateTime v, JsonSerializerOptions o) => w.WriteStringValue(
            v.Kind == DateTimeKind.Unspecified
                ? throw new ArgumentException("a DateTime needs a time zone: use DateTimeOffset, or DateOnly for a day")
                : Iso(new DateTimeOffset(v)));
    }
}
