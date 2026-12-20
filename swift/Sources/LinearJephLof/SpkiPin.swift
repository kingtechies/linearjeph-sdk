import Foundation

/// Certificate pinning helper that works on SPKI hashes (survives certificate renewal if the key is kept).
/// Wire it into `URLSessionDelegate.urlSession(_:didReceive:)`: hash the server leaf (or an intermediate) public key
/// info and call `matches`. Always ship at least two pins (current + backup) so a key rotation cannot brick the app.
public enum SpkiPin {
    /// base64(SHA-256(DER SubjectPublicKeyInfo)), the same form as HPKP and `openssl ... | base64`.
    public static func pin(forSubjectPublicKeyInfo der: Data) -> String {
        Hashing.sha256(der).base64EncodedString()
    }

    /// Constant-time comparison of a presented pin against the allowed set.
    public static func matches(presentedPin: String, allowed: [String]) -> Bool {
        let p = Array(presentedPin.utf8)
        var ok = false
        for a in allowed {
            let b = Array(a.utf8)
            var diff = p.count ^ b.count
            for i in 0..<min(p.count, b.count) { diff |= Int(p[i] ^ b[i]) }
            if diff == 0 { ok = true }
        }
        return ok
    }

    public enum PinSetIssue: Equatable, Sendable { case tooFewPins, malformedPin(String), duplicatePin(String) }

    /// A pin set must have a backup pin and only well-formed, distinct SHA-256 base64 values.
    public static func validate(_ pins: [String]) -> [PinSetIssue] {
        var issues: [PinSetIssue] = []
        var seen = Set<String>()
        for p in pins {
            if Data(base64Encoded: p)?.count != 32 { issues.append(.malformedPin(p)) }
            if !seen.insert(p).inserted { issues.append(.duplicatePin(p)) }
        }
        if Set(pins).count < 2 { issues.append(.tooFewPins) }
        return issues
    }
}
