package cc.linearjeph.prophecy;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * What every oracle tool returns. {@code plain} is empty when the server sends none. {@code raw} is the whole answer,
 * including fields added after this release. Sections, actions and sources are JSON objects.
 */
public record OracleResult(String tool, String title, String basis, String note, String version,
        Optional<OraclePlain> plain, String summary, List<Object> sections, List<Object> actions, List<Object> sources,
        String confidence, List<Object> limits, Map<String, Object> data, Map<String, Object> raw) {

    static String text(Object o) { return o instanceof String s ? s : ""; }

    @SuppressWarnings("unchecked")
    private static List<Object> list(Object o) { return o instanceof List<?> ? (List<Object>) o : List.of(); }

    @SuppressWarnings("unchecked")
    static OracleResult from(Map<String, Object> r) {
        Map<String, Object> data = r.get("data") instanceof Map<?, ?> ? (Map<String, Object>) r.get("data") : Map.of();
        return new OracleResult(text(r.get("tool")), text(r.get("title")), text(r.get("basis")), text(r.get("note")),
                text(r.get("version")), Optional.ofNullable(OraclePlain.from(r.get("plain"))), text(r.get("summary")),
                list(r.get("sections")), list(r.get("actions")), list(r.get("sources")), text(r.get("confidence")),
                list(r.get("limits")), data, r);
    }
}
