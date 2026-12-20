package cc.linearjeph.lof;

import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * Keeps the signed policy bundle fresh: conditional fetch (ETag), 60 s cache, signature verified before use.
 * Fails open: on any fetch or verification error it keeps serving the last good bundle (or null, meaning
 * "no per-route rules") and reports the problem through {@code warn}. A bundle that fails verification is
 * never used.
 */
public final class BundleSource implements Supplier<PolicyBundle> {
    private final LofClient client;
    private final String bundleKey;
    private final long ttlMillis;
    private final LongSupplier clockMillis;
    private final Consumer<String> warn;
    private PolicyBundle current;
    private String etag;
    private long fetchedAt = Long.MIN_VALUE;

    public BundleSource(LofClient client, String bundleKey, Consumer<String> warn) {
        this(client, bundleKey, 60_000, System::currentTimeMillis, warn);
    }

    public BundleSource(LofClient client, String bundleKey, long ttlMillis, LongSupplier clockMillis, Consumer<String> warn) {
        this.client = client;
        this.bundleKey = bundleKey;
        this.ttlMillis = ttlMillis;
        this.clockMillis = clockMillis;
        this.warn = warn == null ? m -> { } : warn;
    }

    @Override
    public synchronized PolicyBundle get() {
        long now = clockMillis.getAsLong();
        if (fetchedAt != Long.MIN_VALUE && now - fetchedAt < ttlMillis) return current;
        try {
            LofClient.Raw r = client.policyBundle(etag);
            if (r.status() == 304) {
                fetchedAt = now;
            } else {
                current = PolicyBundle.parse(r.body(), bundleKey);
                etag = r.header("etag");
                fetchedAt = now;
            }
        } catch (RuntimeException e) {
            // Keep the last good bundle. Back off for a short time so a dead API is not hit on every request.
            fetchedAt = now - ttlMillis + Math.min(ttlMillis, 5_000);
            warn.accept("LOF policy bundle not refreshed: " + e.getClass().getSimpleName());
        }
        return current;
    }
}
