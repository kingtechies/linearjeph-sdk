package cc.linearjeph.lof;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Tamper-evident audit chain helpers (CONTRACT-v2 section D).
 * {@code hash = hex(SHA256(prev_hash + "\n" + canonical_json({seq, at, actor, action, target, data})))},
 * genesis {@code prev_hash} is 64 zeros.
 */
public final class AuditChain {
    public static final String GENESIS = "0".repeat(64);

    private AuditChain() {}

    /** Result of {@link #verifyChain}. {@code firstBadSeq} is -1 when the chain is intact. */
    public static final class Verification {
        public final boolean ok;
        public final long headSeq;
        public final String headHash;
        public final long firstBadSeq;

        Verification(boolean ok, long headSeq, String headHash, long firstBadSeq) {
            this.ok = ok;
            this.headSeq = headSeq;
            this.headHash = headHash;
            this.firstBadSeq = firstBadSeq;
        }
    }

    /** Computes the hash of one event body (seq, at, actor, action, target, data) on top of prevHash. */
    public static String hash(String prevHash, Map<String, Object> event) {
        Map<String, Object> body = new LinkedHashMap<>();
        for (String k : new String[] {"seq", "at", "actor", "action", "target", "data"}) body.put(k, event.get(k));
        return Codec.sha256Hex(Codec.utf8(prevHash + "\n" + Canonical.json(body)));
    }

    /** Builds the next event on top of {@code prev} (null for genesis); fills prev_hash and hash. */
    public static Map<String, Object> next(Map<String, Object> prev, long at, String actor, String action,
                                           String target, Map<String, Object> data) {
        long seq = prev == null ? 1 : ((Number) prev.get("seq")).longValue() + 1;
        String prevHash = prev == null ? GENESIS : (String) prev.get("hash");
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("seq", seq);
        e.put("at", at);
        e.put("actor", actor);
        e.put("action", action);
        e.put("target", target);
        e.put("data", data == null ? new LinkedHashMap<String, Object>() : data);
        e.put("prev_hash", prevHash);
        e.put("hash", hash(prevHash, e));
        return e;
    }

    /** Recomputes the chain locally; events must be in order starting at seq 1. */
    public static Verification verifyChain(List<Map<String, Object>> events) {
        return verifyChain(events, GENESIS, 1);
    }

    /** For an export starting mid-chain: pass the prev_hash and seq of the first event. */
    public static Verification verifyChain(List<Map<String, Object>> events, String startPrevHash, long startSeq) {
        String prev = startPrevHash;
        long expectSeq = startSeq;
        long headSeq = startSeq - 1;
        String headHash = startPrevHash;
        for (Map<String, Object> e : events) {
            long seq = e.get("seq") instanceof Number ? ((Number) e.get("seq")).longValue() : -1;
            try {
                if (seq != expectSeq
                        || !(e.get("prev_hash") instanceof String) || !Codec.eq((String) e.get("prev_hash"), prev)
                        || !(e.get("hash") instanceof String)
                        || !Codec.eq((String) e.get("hash"), hash(prev, e))) {
                    return new Verification(false, headSeq, headHash, seq < 0 ? expectSeq : seq);
                }
            } catch (IllegalArgumentException bad) {
                return new Verification(false, headSeq, headHash, expectSeq);
            }
            prev = (String) e.get("hash");
            headSeq = seq;
            headHash = prev;
            expectSeq++;
        }
        return new Verification(true, headSeq, headHash, -1);
    }
}
