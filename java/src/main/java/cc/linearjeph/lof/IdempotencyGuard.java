package cc.linearjeph.lof;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * Makes a money-moving operation run at most once per idempotency key. The first call runs the operation and
 * stores its result; a repeat with the same key and the same request returns the stored result without running
 * it again; a repeat with a different request is refused; a repeat while the first is still running is refused
 * (retry later). A failed operation releases the key so the client can retry. Plug your database in through
 * {@link Store} (an INSERT with a unique key is the atomic step).
 */
public final class IdempotencyGuard {
    public static final long DEFAULT_TTL_SECONDS = 24 * 3600;

    /** Stored state for one key. */
    public static final class Entry {
        public final String fingerprint;
        public final String result;
        public final long expiresAt;

        public Entry(String fingerprint, String result, long expiresAt) {
            this.fingerprint = fingerprint;
            this.result = result;
            this.expiresAt = expiresAt;
        }

        public boolean inProgress() { return result == null; }
    }

    public interface Store {
        /** Atomic insert; true when this caller created the entry. Expired entries count as absent. */
        boolean putIfAbsent(String key, Entry e, long now);

        Entry get(String key);

        void put(String key, Entry e);

        void remove(String key);
    }

    /** Thread-safe in-memory store for tests and single-node use. */
    public static final class MemoryStore implements Store {
        private final Map<String, Entry> map = new ConcurrentHashMap<>();

        @Override
        public boolean putIfAbsent(String key, Entry e, long now) {
            boolean[] created = {false};
            map.compute(key, (k, cur) -> {
                if (cur == null || cur.expiresAt <= now) {
                    created[0] = true;
                    return e;
                }
                return cur;
            });
            return created[0];
        }

        @Override public Entry get(String key) { return map.get(key); }

        @Override public void put(String key, Entry e) { map.put(key, e); }

        @Override public void remove(String key) { map.remove(key); }
    }

    /** Raised for key reuse with a different request, or a duplicate that is still in flight. */
    public static final class IdempotencyException extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final boolean inFlight;

        public IdempotencyException(String message, boolean inFlight) {
            super(message);
            this.inFlight = inFlight;
        }

        /** True: the first request is still running, retry shortly. False: the key was reused for a different request. */
        public boolean inFlight() { return inFlight; }
    }

    /** The result and whether it was replayed from an earlier call. */
    public static final class Outcome {
        public final String result;
        public final boolean replayed;

        Outcome(String result, boolean replayed) {
            this.result = result;
            this.replayed = replayed;
        }
    }

    private final Store store;
    private final long ttlSeconds;
    private final LongSupplier clockSeconds;

    public IdempotencyGuard(Store store) { this(store, DEFAULT_TTL_SECONDS, () -> System.currentTimeMillis() / 1000); }

    public IdempotencyGuard(Store store, long ttlSeconds, LongSupplier clockSeconds) {
        this.store = store;
        this.ttlSeconds = ttlSeconds;
        this.clockSeconds = clockSeconds;
    }

    /** Fingerprint a request: any stable string (for example the canonical JSON of the body plus the route). */
    public static String fingerprint(String requestDescription) { return Codec.sha256Hex(Codec.utf8(requestDescription)); }

    public Outcome execute(String key, String requestDescription, Supplier<String> operation) {
        if (key == null || key.isEmpty() || key.length() > 255) throw new IllegalArgumentException("idempotency key required (1-255 chars)");
        String fp = fingerprint(requestDescription);
        long now = clockSeconds.getAsLong();
        if (!store.putIfAbsent(key, new Entry(fp, null, now + ttlSeconds), now)) {
            Entry e = store.get(key);
            if (e == null) return execute(key, requestDescription, operation); // expired between the two calls
            if (!Codec.eq(e.fingerprint, fp)) throw new IdempotencyException("idempotency key reused with a different request", false);
            if (e.inProgress()) throw new IdempotencyException("a request with this key is still in progress", true);
            return new Outcome(e.result, true);
        }
        try {
            String result = operation.get();
            if (result == null) throw new IllegalStateException("operation returned null");
            store.put(key, new Entry(fp, result, now + ttlSeconds));
            return new Outcome(result, false);
        } catch (RuntimeException e) {
            store.remove(key);
            throw e;
        }
    }
}
