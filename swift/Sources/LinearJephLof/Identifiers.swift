import Foundation

/// LOF identifier tokens (`lofh1_`), normalisation and masking. See docs/lof/CONTRACT.md section 2.
///
/// Raw BVN, NIN, phone, email and account numbers never leave the device: only tokens do.
public enum Lof {
    public static let tokenPrefix = "lofh1_"

    // MARK: scalar helpers (ASCII only, so Unicode digits never sneak in)

    @inline(__always) private static func isDigit(_ u: Unicode.Scalar) -> Bool { u.value >= 0x30 && u.value <= 0x39 }

    private static func digitsOnly(_ s: String) -> String {
        var out = String.UnicodeScalarView()
        for u in s.unicodeScalars where isDigit(u) { out.append(u) }
        return String(out)
    }

    private static func allDigits(_ s: String) -> Bool {
        !s.isEmpty && s.unicodeScalars.allSatisfy(isDigit)
    }

    /// Java-style trim: drops every scalar <= U+0020.
    private static func trim(_ s: String) -> String {
        let u = Array(s.unicodeScalars)
        var a = 0, b = u.count
        while a < b && u[a].value <= 0x20 { a += 1 }
        while b > a && u[b - 1].value <= 0x20 { b -= 1 }
        var v = String.UnicodeScalarView()
        v.append(contentsOf: u[a..<b])
        return String(v)
    }

    // MARK: normalize

    /// Returns the canonical form for the kind, or throws `LofError.invalid`.
    public static func normalize(_ kind: String, _ value: String) throws -> String {
        switch kind {
        case "bvn", "nin":
            let d = digitsOnly(value)
            guard d.unicodeScalars.count == 11 else { throw LofError.invalid(kind) }
            return d
        case "phone":
            var d = digitsOnly(value)
            let n = d.unicodeScalars.count
            if n == 11, d.hasPrefix("0") { d = "234" + d.dropFirst() }
            else if n == 10, let f = d.first, "789".contains(f) { d = "234" + d }
            guard d.unicodeScalars.count == 13, d.hasPrefix("234") else { throw LofError.invalid(kind) }
            return d
        case "email": return try normalizeEmail(value)
        case "account": return try normalizeAccount(value)
        case "device":
            let t = trim(value)
            let n = t.unicodeScalars.count
            guard n >= 1 && n <= 256 else { throw LofError.invalid(kind) }
            return t
        case "ip": return try normalizeIp(value)
        default: throw LofError.unknownKind(kind)
        }
    }

    private static func normalizeEmail(_ value: String) throws -> String {
        let s = trim(value).lowercased()
        let parts = s.split(separator: "@", omittingEmptySubsequences: false)
        guard parts.count == 2 else { throw LofError.invalid("email") }
        var local = String(parts[0])
        var domain = String(parts[1])
        if let plus = local.firstIndex(of: "+") { local = String(local[local.startIndex..<plus]) }
        if domain == "googlemail.com" { domain = "gmail.com" }
        if domain == "gmail.com" { local = local.replacingOccurrences(of: ".", with: "") }
        guard !local.isEmpty, domain.contains("."), !domain.hasPrefix("."), !domain.hasSuffix(".") else {
            throw LofError.invalid("email")
        }
        return local + "@" + domain
    }

    private static func normalizeAccount(_ value: String) throws -> String {
        let s = Array(trim(value).unicodeScalars)
        var sep = -1
        for (i, c) in s.enumerated() where c == ":" || c == "/" || c == "-" {
            if sep >= 0 { throw LofError.invalid("account") }
            sep = i
        }
        guard sep >= 0 else { throw LofError.invalid("account") }
        func str(_ r: ArraySlice<Unicode.Scalar>) -> String { var v = String.UnicodeScalarView(); v.append(contentsOf: r); return String(v) }
        var bank = str(s[0..<sep])
        let acct = str(s[(sep + 1)...])
        let bl = bank.unicodeScalars.count
        guard bl == 3 || bl == 6, allDigits(bank) else { throw LofError.invalid("account") }
        guard acct.unicodeScalars.count == 10, allDigits(acct) else { throw LofError.invalid("account") }
        if bl == 3 { bank = "000" + bank }
        return bank + ":" + acct
    }

    // MARK: IP (IPv4 dotted quad, IPv6 compressed per RFC 5952)

    private static func parseV4(_ s: String) -> [Int]? {
        let p = s.split(separator: ".", omittingEmptySubsequences: false)
        guard p.count == 4 else { return nil }
        var o: [Int] = []
        for part in p {
            let t = String(part)
            guard !t.isEmpty, t.unicodeScalars.count <= 3, allDigits(t) else { return nil }
            if t.count > 1 && t.hasPrefix("0") { return nil }
            guard let v = Int(t), v <= 255 else { return nil }
            o.append(v)
        }
        return o
    }

    private static func groups(_ part: String, allowV4Last: Bool) -> [Int]? {
        if part.isEmpty { return [] }
        let toks = part.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        var out: [Int] = []
        for (i, t) in toks.enumerated() {
            if allowV4Last && i == toks.count - 1 && t.contains(".") {
                guard let v4 = parseV4(t) else { return nil }
                out.append((v4[0] << 8) | v4[1])
                out.append((v4[2] << 8) | v4[3])
                continue
            }
            let u = Array(t.unicodeScalars)
            guard !u.isEmpty, u.count <= 4 else { return nil }
            var v = 0
            for ch in u {
                let d: Int
                switch ch.value {
                case 0x30...0x39: d = Int(ch.value) - 0x30
                case 0x61...0x66: d = Int(ch.value) - 0x61 + 10
                case 0x41...0x46: d = Int(ch.value) - 0x41 + 10
                default: return nil
                }
                v = v * 16 + d
            }
            out.append(v)
        }
        return out
    }

    private static func normalizeIp(_ value: String) throws -> String {
        let s = trim(value)
        if !s.contains(":") {
            guard let o = parseV4(s) else { throw LofError.invalid("ip") }
            return "\(o[0]).\(o[1]).\(o[2]).\(o[3])"
        }
        // "::" may appear at most once; ":::" is invalid.
        let chars = Array(s.unicodeScalars)
        var dcAt: [Int] = []
        var idx = 0
        while idx + 1 < chars.count {
            if chars[idx] == ":" && chars[idx + 1] == ":" { dcAt.append(idx); idx += 2 } else { idx += 1 }
        }
        guard dcAt.count <= 1, !s.contains(":::") else { throw LofError.invalid("ip") }
        func sub(_ a: Int, _ b: Int) -> String { var v = String.UnicodeScalarView(); v.append(contentsOf: chars[a..<b]); return String(v) }
        var g = [Int](repeating: 0, count: 8)
        if let at = dcAt.first {
            let head = sub(0, at)
            let tail = sub(at + 2, chars.count)
            guard let h = groups(head, allowV4Last: false), let t = groups(tail, allowV4Last: true), h.count + t.count <= 7 else {
                throw LofError.invalid("ip")
            }
            for (i, v) in h.enumerated() { g[i] = v }
            for (i, v) in t.enumerated() { g[8 - t.count + i] = v }
        } else {
            guard let all = groups(s, allowV4Last: true), all.count == 8 else { throw LofError.invalid("ip") }
            g = all
        }
        var bestStart = -1, bestLen = 0
        var i = 0
        while i < 8 {
            if g[i] != 0 { i += 1; continue }
            var j = i
            while j < 8 && g[j] == 0 { j += 1 }
            if j - i > bestLen { bestLen = j - i; bestStart = i }
            i = j
        }
        if bestLen < 2 { bestStart = -1 }
        var out = ""
        i = 0
        while i < 8 {
            if i == bestStart { out += "::"; i += bestLen; continue }
            if !out.isEmpty && !out.hasSuffix(":") { out += ":" }
            out += String(g[i], radix: 16)
            i += 1
        }
        return out
    }

    // MARK: tokens and masks

    /// `"lofh1_" + hex(SHA256("lof:v1:" + kind + ":" + normalized))`.
    public static func tokenize(_ kind: String, _ value: String) throws -> String {
        let n = try normalize(kind, value)
        return tokenPrefix + Hashing.sha256Hex("lof:v1:\(kind):\(n)")
    }

    /// True when the string has the shape of a `lofh1_` token.
    public static func isToken(_ s: String) -> Bool {
        guard s.hasPrefix(tokenPrefix), s.unicodeScalars.count == tokenPrefix.count + 64 else { return false }
        return s.dropFirst(tokenPrefix.count).unicodeScalars.allSatisfy { ($0.value >= 0x30 && $0.value <= 0x39) || ($0.value >= 0x61 && $0.value <= 0x66) }
    }

    /// Display mask: bvn/nin `222*****678`, phone `+234803****567`, email `a***@example.ng`, account `012****789`.
    public static func mask(_ kind: String, _ value: String) throws -> String {
        let n = try normalize(kind, value)
        switch kind {
        case "bvn", "nin":
            return String(n.prefix(3)) + "*****" + String(n.suffix(3))
        case "phone":
            return "+" + String(n.prefix(6)) + "****" + String(n.suffix(3))
        case "email":
            let at = n.firstIndex(of: "@")!
            return String(n[n.startIndex]) + "***" + String(n[at...])
        case "account":
            let acct = String(n[n.index(after: n.firstIndex(of: ":")!)...])
            return String(acct.prefix(3)) + "****" + String(acct.suffix(3))
        default:
            throw LofError.unknownKind(kind)
        }
    }
}
