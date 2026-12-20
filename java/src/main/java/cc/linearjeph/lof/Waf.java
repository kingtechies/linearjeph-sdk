package cc.linearjeph.lof;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Lightweight in-app WAF heuristics: SQL injection, XSS, path traversal and command injection signatures
 * scored over the path, query values and JSON string values. Report-only by default; a request blocks only
 * in {@link Mode#BLOCK} and when the score reaches the threshold (default 5). This is a safety net, not a
 * replacement for parameterised queries and output encoding.
 */
public final class Waf {
    public enum Mode { OFF, REPORT, BLOCK }

    private static final class Rule {
        final String id;
        final int weight;
        final Pattern re;

        Rule(String id, int weight, String re) {
            this.id = id;
            this.weight = weight;
            this.re = Pattern.compile(re, Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
        }
    }

    private static final List<Rule> RULES = List.of(
            new Rule("sqli.union", 5, "\\bunion\\b[\\s/*()+]+(all[\\s/*()+]+)?select\\b"),
            new Rule("sqli.tautology", 5, "(['\"`)]|\\b\\d+)\\s*\\b(or|and)\\b\\s*['\"`(]?\\s*(\\w+)\\s*['\"`)]?\\s*(=|like)\\s*['\"`(]?\\s*\\w+"),
            new Rule("sqli.comment", 3, "(['\"`)])\\s*(--|#|/\\*)"),
            new Rule("sqli.stacked", 5, ";\\s*(drop|delete|insert|update|alter|truncate|create|exec|declare)\\b"),
            new Rule("sqli.time", 5, "\\b(sleep|benchmark|pg_sleep|waitfor\\s+delay)\\s*\\("),
            new Rule("sqli.meta", 4, "\\b(information_schema|sqlite_master|pg_catalog|xp_cmdshell|load_file|into\\s+outfile)\\b"),
            new Rule("xss.script", 5, "<\\s*/?\\s*script\\b"),
            new Rule("xss.handler", 5, "<[^>]{0,200}\\bon[a-z]{3,20}\\s*="),
            new Rule("xss.js_uri", 4, "\\b(javascript|vbscript)\\s*:"),
            new Rule("xss.tag", 3, "<\\s*(iframe|object|embed|svg|math|img|link|meta|body)\\b"),
            new Rule("xss.data_html", 4, "data\\s*:\\s*text/html"),
            new Rule("path.traversal", 5, "(\\.\\.[/\\\\])|([/\\\\]\\.\\.([/\\\\]|$))|(^\\.\\.$)"),
            new Rule("path.sensitive", 5, "(/etc/(passwd|shadow|hosts)|/proc/self/|\\bwin\\.ini\\b|\\bboot\\.ini\\b|c:[/\\\\]windows)"),
            new Rule("cmd.chain", 5, "(;|\\|\\||&&|\\|)\\s*(cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|zsh|python\\d?|perl|ruby|php|powershell|cmd)\\b"),
            new Rule("cmd.subst", 5, "(\\$\\([^)]*\\)|`[^`]+`|\\$\\{[^}]*\\})"),
            new Rule("cmd.redirect", 3, "[<>]\\s*/(etc|dev|proc|tmp)/"),
            new Rule("null.byte", 5, "\\u0000"));

    private final Mode mode;
    private final int threshold;

    public Waf(Mode mode, int threshold) {
        this.mode = mode;
        this.threshold = Math.max(1, threshold);
    }

    public Waf(Mode mode) { this(mode, 5); }

    /** Score and the ids of the signatures that matched. */
    public static final class Verdict {
        public final int score;
        public final List<String> matches;
        public final boolean blocked;

        Verdict(int score, List<String> matches, boolean blocked) {
            this.score = score;
            this.matches = matches;
            this.blocked = blocked;
        }
    }

    /** Scores a single string (decoded up to twice, NFKC-normalised, control whitespace folded). */
    public static Verdict scoreString(String s) {
        Set<String> hit = new LinkedHashSet<>();
        int score = 0;
        for (String variant : variants(s)) {
            for (Rule r : RULES) {
                if (!hit.contains(r.id) && r.re.matcher(variant).find()) {
                    hit.add(r.id);
                    score += r.weight;
                }
            }
        }
        return new Verdict(score, new ArrayList<>(hit), false);
    }

    private static List<String> variants(String s) {
        List<String> out = new ArrayList<>(3);
        String cur = s;
        out.add(cur);
        for (int i = 0; i < 2; i++) {
            String d = urlDecode(cur);
            if (d.equals(cur)) break;
            cur = d;
            out.add(cur);
        }
        String last = Normalizer.normalize(cur, Normalizer.Form.NFKC);
        last = last.replaceAll("[\\t\\r\\n\\f\\u000b]+", " ");
        if (!out.contains(last)) out.add(last);
        return out;
    }

    private static String urlDecode(String s) {
        if (s.indexOf('%') < 0 && s.indexOf('+') < 0) return s;
        try {
            return URLDecoder.decode(s.replace("+", " "), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }

    /** Inspects the path, query values and every string inside a parsed JSON body. */
    public Verdict inspect(String path, Map<String, ? extends Collection<String>> query, Object jsonBody) {
        if (mode == Mode.OFF) return new Verdict(0, List.of(), false);
        List<String> strings = new ArrayList<>();
        if (path != null) strings.add(path);
        if (query != null) {
            for (Map.Entry<String, ? extends Collection<String>> e : query.entrySet()) {
                strings.add(e.getKey());
                if (e.getValue() != null) strings.addAll(e.getValue());
            }
        }
        collectStrings(jsonBody, strings, 0);
        Set<String> hit = new LinkedHashSet<>();
        int score = 0;
        for (String s : strings) {
            if (s == null || s.isEmpty()) continue;
            if (s.length() > 16_384) s = s.substring(0, 16_384);
            Verdict v = scoreString(s);
            for (String m : v.matches) {
                if (hit.add(m)) {
                    for (Rule r : RULES) if (r.id.equals(m)) score += r.weight;
                }
            }
        }
        return new Verdict(score, new ArrayList<>(hit), mode == Mode.BLOCK && score >= threshold);
    }

    private static void collectStrings(Object o, List<String> out, int depth) {
        if (o == null || depth > 32 || out.size() > 2000) return;
        if (o instanceof String) {
            out.add((String) o);
        } else if (o instanceof Map) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) o).entrySet()) {
                if (e.getKey() instanceof String) out.add((String) e.getKey());
                collectStrings(e.getValue(), out, depth + 1);
            }
        } else if (o instanceof Iterable) {
            for (Object x : (Iterable<?>) o) collectStrings(x, out, depth + 1);
        }
    }

    public Mode mode() { return mode; }

    static String lower(String s) { return s == null ? "" : s.toLowerCase(Locale.ROOT); }
}
