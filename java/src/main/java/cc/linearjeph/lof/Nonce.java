package cc.linearjeph.lof;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.LongSupplier;

/** Replay protection: a nonce is accepted once within its TTL. */
public final class Nonce {
    /** Pluggable store (Redis SET NX EX in production). Must be atomic. */
    public interface Store {
        /** True if the nonce was not present (and is now recorded for ttlSeconds). */
        boolean putIfAbsent(String nonce, long ttlSeconds);
    }

    /** Bounded in-memory store; the oldest entries are evicted past {@code maxEntries}. */
    public static final class MemoryStore implements Store {
        private final Map<String, Long> seen = new LinkedHashMap<>();
        private final int maxEntries;
        private final LongSupplier clockMillis;

        public MemoryStore() { this(100_000, System::currentTimeMillis); }

        public MemoryStore(int maxEntries, LongSupplier clockMillis) {
            this.maxEntries = maxEntries;
            this.clockMillis = clockMillis;
        }

        @Override
        public synchronized boolean putIfAbsent(String nonce, long ttlSeconds) {
            long now = clockMillis.getAsLong();
            Long exp = seen.get(nonce);
            if (exp != null && exp > now) return false;
            if (seen.size() >= maxEntries) {
                seen.values().removeIf(t -> t <= now);
                Iterator<String> it = seen.keySet().iterator();
                while (seen.size() >= maxEntries && it.hasNext()) {
                    it.next();
                    it.remove();
                }
            }
            seen.remove(nonce);
            seen.put(nonce, now + ttlSeconds * 1000);
            return true;
        }
    }

    private Nonce() {}

    /** True when the nonce is fresh. Empty, oversize or non-printable nonces are rejected. */
    public static boolean check(Store store, String nonce, long ttlSeconds) {
        if (nonce == null || nonce.isEmpty() || nonce.length() > 256 || ttlSeconds <= 0) return false;
        for (int i = 0; i < nonce.length(); i++) {
            char c = nonce.charAt(i);
            if (c < 0x21 || c > 0x7e) return false;
        }
        return store.putIfAbsent(nonce, ttlSeconds);
    }
}
