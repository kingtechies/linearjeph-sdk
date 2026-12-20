package cc.linearjeph.lof;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * PII and secret redaction for log lines and structured log maps, with no JSON library. Covers API keys and
 * tokens, JWTs, bearer headers, emails, Nigerian phone numbers, 11-digit BVN/NIN-shaped numbers, card numbers
 * (Luhn-checked), and values of sensitive keys such as password, pin, otp, cvv, bvn, nin and authorization.
 * It errs on the side of redacting: a bare 11-digit number in a log line is masked even if it was an amount.
 */
public final class Redactor {
    private static final String SENSITIVE = "password|passwd|pin|otp|cvv|cvc|secret|token|authorization|api[_-]?key|apikey|bvn|nin|"
            + "card[_-]?number|pan|private[_-]?key|refresh[_-]?token|session|cookie";

    private static final Pattern KV_JSON = Pattern.compile("(\"(?:" + SENSITIVE + ")\"\\s*:\\s*)(\"[^\"]*\"|[^,}\\s]+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern KV_PLAIN = Pattern.compile("(\\b(?:" + SENSITIVE + ")\\b\\s*[=:]\\s*)(\"[^\"]*\"|'[^']*'|(?:(?:bearer|basic)\\s+)?[^\\s,;&\"']+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern BEARER = Pattern.compile("(?i)\\b(bearer|basic)\\s+[A-Za-z0-9._~+/=-]{8,}");
    private static final Pattern LJ_KEY = Pattern.compile("\\b(ljk|whsec|lofbk|lrt1|lofe1)_[A-Za-z0-9_.=-]{6,}");
    private static final Pattern LOF_TOKEN = Pattern.compile("\\blof[hv]1?_[A-Za-z0-9]{10,}");
    private static final Pattern JWT = Pattern.compile("\\beyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]*");
    private static final Pattern EMAIL = Pattern.compile("\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b");
    private static final Pattern PAN = Pattern.compile("(?<![\\d-])(?:\\d[ -]?){12,18}\\d(?![\\d-])");
    private static final Pattern PHONE = Pattern.compile("(?<![\\d+])(?:\\+?234|0)[789]\\d{9}(?!\\d)");
    private static final Pattern ELEVEN = Pattern.compile("(?<![\\d.])\\d{11}(?!\\d)");

    private Redactor() {}

    /** Redacts one string. Safe to call on any log message; null stays null. */
    public static String redact(String s) {
        if (s == null || s.isEmpty()) return s;
        String t = s;
        t = KV_JSON.matcher(t).replaceAll("$1\"[redacted]\"");
        t = KV_PLAIN.matcher(t).replaceAll("$1[redacted]");
        t = BEARER.matcher(t).replaceAll("$1 [redacted]");
        t = JWT.matcher(t).replaceAll("[jwt redacted]");
        t = LJ_KEY.matcher(t).replaceAll("$1_[redacted]");
        t = LOF_TOKEN.matcher(t).replaceAll("[lof token redacted]");
        t = replaceEmails(t);
        t = replacePan(t);
        t = replacePhones(t);
        t = replaceEleven(t);
        return t;
    }

    private static String replaceEmails(String t) {
        Matcher m = EMAIL.matcher(t);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String masked;
            try {
                masked = Lof.mask("email", m.group());
            } catch (IllegalArgumentException e) {
                masked = "[email redacted]";
            }
            m.appendReplacement(sb, Matcher.quoteReplacement(masked));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String replacePan(String t) {
        Matcher m = PAN.matcher(t);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String digits = m.group().replaceAll("[ -]", "");
            boolean card = digits.length() >= 13 && digits.length() <= 19 && luhn(digits);
            m.appendReplacement(sb, Matcher.quoteReplacement(card ? "[card ****" + digits.substring(digits.length() - 4) + "]" : m.group()));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String replacePhones(String t) {
        Matcher m = PHONE.matcher(t);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String masked;
            try {
                masked = Lof.mask("phone", m.group());
            } catch (IllegalArgumentException e) {
                masked = "[phone redacted]";
            }
            m.appendReplacement(sb, Matcher.quoteReplacement(masked));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String replaceEleven(String t) {
        Matcher m = ELEVEN.matcher(t);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String d = m.group();
            m.appendReplacement(sb, Matcher.quoteReplacement(d.substring(0, 3) + "*****" + d.substring(8)));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    static boolean luhn(String digits) {
        int sum = 0;
        boolean dbl = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int d = digits.charAt(i) - '0';
            if (dbl) {
                d *= 2;
                if (d > 9) d -= 9;
            }
            sum += d;
            dbl = !dbl;
        }
        return sum % 10 == 0;
    }

    private static final Pattern SENSITIVE_KEY = Pattern.compile("(?i)^(?:" + SENSITIVE + ")$|(?i).*(?:password|secret|token|api[_-]?key).*");

    /** Deep copy of a map/list structure with sensitive keys blanked and every string value redacted. */
    @SuppressWarnings("unchecked")
    public static Object redactValue(Object v) {
        if (v instanceof String) return redact((String) v);
        if (v instanceof Map) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                String k = String.valueOf(e.getKey());
                out.put(k, SENSITIVE_KEY.matcher(k).matches() ? "[redacted]" : redactValue(e.getValue()));
            }
            return out;
        }
        if (v instanceof List) {
            List<Object> out = new java.util.ArrayList<>();
            for (Object o : (List<Object>) v) out.add(redactValue(o));
            return out;
        }
        return v;
    }
}
