package cc.linearjeph.prophecy;

import java.util.List;
import java.util.Map;

/** A result in everyday words. {@code trust} says how far to rely on it. */
public record OraclePlain(String what, String means, String next, String trust, List<Word> words) {
    /** A term used in the result and what it means. */
    public record Word(String term, String meaning) {}

    static OraclePlain from(Object raw) {
        if (!(raw instanceof Map<?, ?> m)) return null;
        List<Word> words = m.get("words") instanceof List<?> l
                ? l.stream().filter(w -> w instanceof Map<?, ?>).map(w -> (Map<?, ?>) w)
                        .map(w -> new Word(OracleResult.text(w.get("term")), OracleResult.text(w.get("meaning")))).toList()
                : List.of();
        return new OraclePlain(OracleResult.text(m.get("what")), OracleResult.text(m.get("means")),
                OracleResult.text(m.get("next")), OracleResult.text(m.get("trust")), words);
    }
}
