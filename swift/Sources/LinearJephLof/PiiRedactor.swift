import Foundation

/// Scrubs PII and secrets from text before it reaches logs, analytics or crash reports. Idempotent.
public enum PiiRedactor {
    private static let rules: [(NSRegularExpression, String)] = {
        let spec: [(String, String)] = [
            (#"\bljk_[A-Za-z0-9_\-]{8,}"#, "ljk_[redacted]"),
            (#"\bwhsec_[A-Za-z0-9_\-]{8,}"#, "whsec_[redacted]"),
            (#"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*"#, "[jwt-redacted]"),
            (#"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"#, "[email-redacted]"),
            (#"(?<![0-9])(?:\+?234|0)[789][0-9]{9}(?![0-9])"#, "[phone-redacted]"),
            (#"(?<![0-9])[0-9]{13,19}(?![0-9])"#, "[card-redacted]"),
            (#"(?<![0-9])[0-9]{11}(?![0-9])"#, "[id-redacted]"),
            (#"(?<![0-9])[0-9]{10}(?![0-9])"#, "[acct-redacted]"),
        ]
        return spec.compactMap { p, r in (try? NSRegularExpression(pattern: p)).map { ($0, r) } }
    }()

    public static func redact(_ text: String) -> String {
        var s = text
        for (re, repl) in rules {
            s = re.stringByReplacingMatches(in: s, range: NSRange(s.startIndex..., in: s), withTemplate: repl)
        }
        return s
    }
}
