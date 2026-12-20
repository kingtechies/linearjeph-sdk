import Foundation
/// Integer kobo helpers. Never a Double or Decimal. All arithmetic is overflow-checked (throws `LofError.overflow`).
public enum Money {
    @inline(__always) private static func isDigit(_ u: Unicode.Scalar) -> Bool { u.value >= 0x30 && u.value <= 0x39 }

    /// Parses `-?(0|[1-9]\d{0,15})(\.\d{1,2})?` to kobo. Rejects floats, exponents, commas and spaces.
    public static func parse(_ text: String) throws -> Int64 {
        let u = Array(text.unicodeScalars)
        var i = 0
        let n = u.count
        var neg = false
        if i < n && u[i] == "-" { neg = true; i += 1 }
        let start = i
        while i < n && isDigit(u[i]) { i += 1 }
        let intLen = i - start
        guard intLen >= 1, intLen <= 16 else { throw LofError.invalid("amount") }
        if intLen > 1 && u[start] == "0" { throw LofError.invalid("amount") }
        var whole: Int64 = 0
        for k in start..<i { whole = whole * 10 + Int64(u[k].value - 0x30) }
        var frac: Int64 = 0
        if i < n {
            guard u[i] == "." else { throw LofError.invalid("amount") }
            i += 1
            let fs = i
            while i < n && isDigit(u[i]) { i += 1 }
            let fl = i - fs
            guard i == n, fl >= 1, fl <= 2 else { throw LofError.invalid("amount") }
            for k in fs..<i { frac = frac * 10 + Int64(u[k].value - 0x30) }
            if fl == 1 { frac *= 10 }
        }
        let (m, o1) = whole.multipliedReportingOverflow(by: 100)
        let (kobo, o2) = m.addingReportingOverflow(frac)
        if o1 || o2 { throw LofError.overflow }
        return neg ? -kobo : kobo
    }

    /// Formats kobo as `12.30`.
    public static func format(_ kobo: Int64) -> String {
        let neg = kobo < 0
        let mag = kobo.magnitude
        let q = mag / 100, r = mag % 100
        return (neg ? "-" : "") + String(q) + "." + (r < 10 ? "0" : "") + String(r)
    }

    public static func add(_ a: Int64, _ b: Int64) throws -> Int64 {
        let (v, o) = a.addingReportingOverflow(b); if o { throw LofError.overflow }; return v
    }

    public static func sub(_ a: Int64, _ b: Int64) throws -> Int64 {
        let (v, o) = a.subtractingReportingOverflow(b); if o { throw LofError.overflow }; return v
    }

    public static func mul(_ a: Int64, _ k: Int64) throws -> Int64 {
        let (v, o) = a.multipliedReportingOverflow(by: k); if o { throw LofError.overflow }; return v
    }

    /// Largest-remainder split; ties go to the lower index. The parts always sum to `total`.
    public static func allocate(_ total: Int64, _ ratios: [Int64]) throws -> [Int64] {
        guard total >= 0 else { throw LofError.invalid("total") }
        guard !ratios.isEmpty else { throw LofError.invalid("ratios") }
        var sum: UInt64 = 0
        for r in ratios {
            guard r >= 0 else { throw LofError.invalid("ratios") }
            let (s, o) = sum.addingReportingOverflow(UInt64(r)); if o { throw LofError.overflow }
            sum = s
        }
        guard sum > 0 else { throw LofError.invalid("ratios") }
        var parts: [Int64] = []
        var rems: [UInt64] = []
        var allocated: Int64 = 0
        for r in ratios {
            let (hi, lo) = UInt64(total).multipliedFullWidth(by: UInt64(r))
            let (q, rem) = sum.dividingFullWidth((hi, lo))
            parts.append(Int64(q))
            rems.append(rem)
            allocated += Int64(q)
        }
        var left = total - allocated
        var done = [Bool](repeating: false, count: ratios.count)
        while left > 0 {
            var best = -1
            for i in 0..<ratios.count where !done[i] {
                if best < 0 || rems[i] > rems[best] { best = i }
            }
            parts[best] += 1
            done[best] = true
            left -= 1
        }
        return parts
    }

    /// Fee in basis points, half-up: `(amount*bps+5000) / 10000`.
    public static func feeBps(_ amountKobo: Int64, _ bps: Int64) throws -> Int64 {
        guard amountKobo >= 0, bps >= 0 else { throw LofError.invalid("amount or bps") }
        let prod = try mul(amountKobo, bps)
        return try add(prod, 5000) / 10000
    }
}

/// A kobo amount that refuses to be decoded from a fraction, exponent or string. Use it in your Codable models.
public struct Kobo: Codable, Equatable, Hashable, Sendable {
    public let value: Int64
    public init(_ value: Int64) { self.value = value }

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        // Int64 decoding already fails for 12.5, 1e3 and "12" in JSONDecoder; a Double/Decimal never gets through.
        self.value = try c.decode(Int64.self)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(value)
    }

    @available(*, unavailable, message: "money is integer kobo; never construct it from a Double")
    public init(_ d: Double) { fatalError() }
    @available(*, unavailable, message: "money is integer kobo; never construct it from a Decimal")
    public init(_ d: Decimal) { fatalError() }
}
