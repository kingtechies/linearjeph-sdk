using System.Text.Json.Nodes;

namespace LinearJeph.Lof;

/// <summary>
/// Caches the verified policy bundle (60 s default, ETag revalidation). Fail-open by default: when a refresh fails
/// the last good bundle is kept, and with none the evaluator is null (no local rules applied).
/// </summary>
public sealed class BundleCache
{
    private readonly Func<string?, CancellationToken, Task<(JsonObject? Bundle, string? ETag)>> _fetch;
    private readonly string _bundleKey;
    private readonly TimeSpan _ttl;
    private readonly Func<DateTimeOffset> _clock;
    private readonly IRateLimiter _rate = new MemoryRateLimiter();
    private readonly SemaphoreSlim _gate = new(1, 1);
    private BundleEvaluator? _current;
    private string? _etag;
    private DateTimeOffset _fetchedAt = DateTimeOffset.MinValue;

    public Exception? LastError { get; private set; }

    public BundleCache(LofClient client, string bundleKey, TimeSpan? ttl = null, Func<DateTimeOffset>? clock = null)
        : this((etag, ct) => client.Net.PolicyBundleAsync(etag, ct), bundleKey, ttl, clock) { }

    public BundleCache(Func<string?, CancellationToken, Task<(JsonObject? Bundle, string? ETag)>> fetch, string bundleKey, TimeSpan? ttl = null, Func<DateTimeOffset>? clock = null)
    {
        _fetch = fetch;
        _bundleKey = bundleKey;
        _ttl = ttl ?? TimeSpan.FromSeconds(60);
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public async Task<BundleEvaluator?> GetAsync(CancellationToken ct = default)
    {
        var now = _clock();
        if (_current is not null && now - _fetchedAt < _ttl) return _current;
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            now = _clock();
            if (_current is not null && now - _fetchedAt < _ttl) return _current;
            try
            {
                var (bundle, etag) = await _fetch(_etag, ct).ConfigureAwait(false);
                if (bundle is not null)
                {
                    if (!PolicyBundle.Verify(bundle, _bundleKey)) throw new LofException(0, "bad_bundle", "bundle signature mismatch");
                    _current = new BundleEvaluator(bundle, _rate);
                    _etag = etag;
                }
                _fetchedAt = now;
                LastError = null;
            }
            catch (Exception e) when (e is LofException or HttpRequestException or OperationCanceledException)
            {
                LastError = e;
                _fetchedAt = now - _ttl + TimeSpan.FromSeconds(5); // retry soon, keep serving the last good bundle
            }
            return _current;
        }
        finally { _gate.Release(); }
    }
}
