package cc.linearjeph.lof;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Fixed-window in-process counters for per-IP and per-account limits from the policy bundle. */
public final class RateLimiter {
    private static final int MAX_KEYS = 200_000;
    private final Map<String, long[]> windows = new ConcurrentHashMap<>();

    /**
     * Counts one hit. Returns 0 when allowed, else the seconds until the window resets.
     * A non-positive limit means "no limit".
     */
    public long hit(String key, long limit, long windowSeconds, long nowMillis) {
        if (limit <= 0 || windowSeconds <= 0) return 0;
        if (windows.size() > MAX_KEYS) purge(nowMillis);
        long windowMs = windowSeconds * 1000;
        long[] w = windows.compute(key, (k, cur) -> {
            long start = nowMillis - (nowMillis % windowMs);
            if (cur == null || cur[0] != start) return new long[] {start, 1};
            return new long[] {cur[0], cur[1] + 1};
        });
        if (w[1] <= limit) return 0;
        return Math.max(1, (w[0] + windowMs - nowMillis + 999) / 1000);
    }

    /** Counts one request in the current fixed window and returns the count including this one. */
    public long count(String key, long windowSeconds, long nowMillis) {
        if (windowSeconds <= 0) return 0;
        if (windows.size() > MAX_KEYS) purge(nowMillis);
        long windowMs = windowSeconds * 1000;
        return windows.compute(key, (k, cur) -> {
            long start = nowMillis - (nowMillis % windowMs);
            if (cur == null || cur[0] != start) return new long[] {start, 1};
            return new long[] {cur[0], cur[1] + 1};
        })[1];
    }

    private void purge(long now) {
        windows.entrySet().removeIf(e -> e.getValue()[0] + 3_600_000L < now);
        if (windows.size() > MAX_KEYS) windows.clear();
    }
}
