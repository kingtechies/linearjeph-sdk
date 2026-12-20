package cc.linearjeph.lof;

import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * Refresh-token rotation with reuse detection. Each token is single use. Presenting a token that was
 * already rotated means it leaked (or the client raced), so the whole family is revoked and the caller
 * must sign in again. Only a SHA-256 of each token is stored.
 */
public final class RefreshTokens {
    /** One stored token. */
    public static final class Entry {
        public final String hash;
        public final String family;
        public final long expiresAt;

        public Entry(String hash, String family, long expiresAt) {
            this.hash = hash;
            this.family = family;
            this.expiresAt = expiresAt;
        }
    }

    /** Pluggable storage. Implement over your database; {@link #markUsed} must be an atomic compare-and-set. */
    public interface Store {
        void save(Entry e);

        Entry find(String hash);

        /** True only for the one caller that flips the token from unused to used. */
        boolean markUsed(String hash);

        void revokeFamily(String family);

        boolean isRevoked(String family);
    }

    /** Thread-safe in-memory store for tests and single-process apps. */
    public static final class MemoryStore implements Store {
        private final Map<String, Entry> entries = new ConcurrentHashMap<>();
        private final Set<String> used = ConcurrentHashMap.newKeySet();
        private final Set<String> revoked = ConcurrentHashMap.newKeySet();

        @Override public void save(Entry e) { entries.put(e.hash, e); }

        @Override public Entry find(String hash) { return entries.get(hash); }

        @Override public boolean markUsed(String hash) { return used.add(hash); }

        @Override public void revokeFamily(String family) { revoked.add(family); }

        @Override public boolean isRevoked(String family) { return revoked.contains(family); }

        public Set<String> revokedFamilies() { return new HashSet<>(revoked); }
    }

    /** Rotation failed; {@link #reuse()} is true when a replayed token revoked its family. */
    public static final class RefreshException extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final boolean reuse;

        public RefreshException(String message, boolean reuse) {
            super(message);
            this.reuse = reuse;
        }

        public boolean reuse() { return reuse; }
    }

    /** The new token and the family it belongs to. */
    public static final class Issued {
        public final String token;
        public final String family;

        Issued(String token, String family) {
            this.token = token;
            this.family = family;
        }
    }

    private final Store store;
    private final long ttlSeconds;
    private final LongSupplier clock;

    public RefreshTokens(Store store, long ttlSeconds) {
        this(store, ttlSeconds, () -> System.currentTimeMillis() / 1000);
    }

    public RefreshTokens(Store store, long ttlSeconds, LongSupplier clockUnixSeconds) {
        if (store == null || ttlSeconds <= 0) throw new IllegalArgumentException("store and positive ttl required");
        this.store = store;
        this.ttlSeconds = ttlSeconds;
        this.clock = clockUnixSeconds;
    }

    /** Starts a family (for example one per device login). Pass your own opaque family id. */
    public Issued issue(String family) {
        if (family == null || family.isEmpty()) throw new IllegalArgumentException("family required");
        return mint(family);
    }

    public Issued rotate(String token) {
        if (token == null || !token.startsWith("lrt1_") || token.length() > 128) throw new RefreshException("invalid token", false);
        String h = Codec.sha256Hex(Codec.utf8(token));
        Entry e = store.find(h);
        if (e == null) throw new RefreshException("unknown token", false);
        if (store.isRevoked(e.family)) throw new RefreshException("family revoked", false);
        if (clock.getAsLong() >= e.expiresAt) throw new RefreshException("expired", false);
        if (!store.markUsed(h)) {
            store.revokeFamily(e.family);
            throw new RefreshException("refresh token reuse detected; family revoked", true);
        }
        return mint(e.family);
    }

    public void revokeFamily(String family) { store.revokeFamily(family); }

    private Issued mint(String family) {
        String token = "lrt1_" + Codec.b64url(Codec.random(32));
        store.save(new Entry(Codec.sha256Hex(Codec.utf8(token)), family, clock.getAsLong() + ttlSeconds));
        return new Issued(token, family);
    }
}
