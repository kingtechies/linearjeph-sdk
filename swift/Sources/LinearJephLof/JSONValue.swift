/// A tiny JSON value with integers only (no floating point anywhere), so money and counters stay exact.
public enum JSONValue: Equatable, Sendable, Encodable {
    case null
    case bool(Bool)
    case int(Int64)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let b): try c.encode(b)
        case .int(let i): try c.encode(i)
        case .string(let s): try c.encode(s)
        case .array(let a): try c.encode(a)
        case .object(let o): try c.encode(o)
        }
    }

    public subscript(key: String) -> JSONValue? {
        if case .object(let o) = self { return o[key] }
        return nil
    }
}

// MARK: canonical JSON (contract v2): keys sorted by code point, no spaces, UTF-8 kept, integers only.
extension JSONValue {
    /// Canonical JSON text: object keys sorted by Unicode code point, `,`/`:` with no spaces, non-ASCII kept as UTF-8,
    /// only `"` `\` and control characters below 0x20 escaped (`\b \t \n \f \r`, else lowercase `\u00xx`); DEL is raw.
    public func canonical() -> String {
        var out = ""
        write(&out)
        return out
    }

    private func write(_ out: inout String) {
        switch self {
        case .null: out += "null"
        case .bool(let b): out += b ? "true" : "false"
        case .int(let i): out += String(i)
        case .string(let s): JSONValue.writeString(s, &out)
        case .array(let a):
            out += "["
            for (i, v) in a.enumerated() { if i > 0 { out += "," }; v.write(&out) }
            out += "]"
        case .object(let o):
            let keys = o.keys.sorted { Array($0.unicodeScalars.map(\.value)).lexicographicallyPrecedes($1.unicodeScalars.map(\.value)) }
            out += "{"
            for (i, k) in keys.enumerated() {
                if i > 0 { out += "," }
                JSONValue.writeString(k, &out)
                out += ":"
                o[k]!.write(&out)
            }
            out += "}"
        }
    }

    private static func writeString(_ s: String, _ out: inout String) {
        out += "\""
        for u in s.unicodeScalars {
            switch u.value {
            case 0x22: out += "\\\""
            case 0x5c: out += "\\\\"
            case 0x08: out += "\\b"
            case 0x09: out += "\\t"
            case 0x0a: out += "\\n"
            case 0x0c: out += "\\f"
            case 0x0d: out += "\\r"
            case 0..<0x20: out += "\\u" + String(format: "%04x", u.value)
            default: out.unicodeScalars.append(u)
            }
        }
        out += "\""
    }

    /// Parses JSON text. Floats (a `.`, `e` or `E` in a number) are refused, per the integers-only rule.
    public static func parse(_ text: String) throws -> JSONValue {
        var p = JSONParser(Array(text.unicodeScalars))
        let v = try p.value()
        p.ws()
        guard p.i == p.s.count else { throw LofError.invalid("trailing data in JSON") }
        return v
    }
}

private struct JSONParser {
    let s: [Unicode.Scalar]
    var i = 0
    init(_ s: [Unicode.Scalar]) { self.s = s }

    mutating func ws() { while i < s.count, [" ", "\n", "\t", "\r"].contains(s[i]) { i += 1 } }
    func bad(_ m: String) -> LofError { LofError.invalid(m) }

    mutating func value() throws -> JSONValue {
        ws()
        guard i < s.count else { throw bad("unexpected end of JSON") }
        switch s[i] {
        case "{":
            i += 1; var o: [String: JSONValue] = [:]; ws()
            if i < s.count, s[i] == "}" { i += 1; return .object(o) }
            while true {
                ws(); let k = try string(); ws()
                guard i < s.count, s[i] == ":" else { throw bad("expected :") }
                i += 1; o[k] = try value(); ws()
                guard i < s.count else { throw bad("unterminated object") }
                if s[i] == "," { i += 1; continue }
                if s[i] == "}" { i += 1; return .object(o) }
                throw bad("expected , or }")
            }
        case "[":
            i += 1; var a: [JSONValue] = []; ws()
            if i < s.count, s[i] == "]" { i += 1; return .array(a) }
            while true {
                a.append(try value()); ws()
                guard i < s.count else { throw bad("unterminated array") }
                if s[i] == "," { i += 1; continue }
                if s[i] == "]" { i += 1; return .array(a) }
                throw bad("expected , or ]")
            }
        case "\"": return .string(try string())
        case "t": try lit("true"); return .bool(true)
        case "f": try lit("false"); return .bool(false)
        case "n": try lit("null"); return .null
        default:
            let start = i
            if s[i] == "-" { i += 1 }
            while i < s.count, s[i].value >= 0x30, s[i].value <= 0x39 { i += 1 }
            if i < s.count, s[i] == "." || s[i] == "e" || s[i] == "E" { throw bad("floats are not allowed") }
            var t = ""; t.unicodeScalars.append(contentsOf: s[start..<i])
            guard let n = Int64(t) else { throw bad("bad number") }
            return .int(n)
        }
    }

    mutating func lit(_ w: String) throws {
        for c in w.unicodeScalars { guard i < s.count, s[i] == c else { throw bad("bad literal") }; i += 1 }
    }

    mutating func hex4() throws -> UInt32 {
        guard i + 4 <= s.count else { throw bad("bad escape") }
        var t = ""; t.unicodeScalars.append(contentsOf: s[i..<i + 4]); i += 4
        guard let v = UInt32(t, radix: 16) else { throw bad("bad escape") }
        return v
    }

    mutating func string() throws -> String {
        guard i < s.count, s[i] == "\"" else { throw bad("expected string") }
        i += 1; var out = String.UnicodeScalarView()
        while i < s.count {
            let c = s[i]; i += 1
            if c == "\"" { return String(out) }
            if c != "\\" { out.append(c); continue }
            guard i < s.count else { break }
            let e = s[i]; i += 1
            switch e {
            case "\"": out.append("\""); case "\\": out.append("\\"); case "/": out.append("/")
            case "b": out.append("\u{08}"); case "f": out.append("\u{0c}"); case "n": out.append("\n")
            case "r": out.append("\r"); case "t": out.append("\t")
            case "u":
                var cp = try hex4()
                if (0xD800..<0xDC00).contains(cp), i + 1 < s.count, s[i] == "\\", s[i + 1] == "u" {
                    i += 2; let lo = try hex4()
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
                }
                guard let u = Unicode.Scalar(cp) else { throw bad("lone surrogate") }
                out.append(u)
            default: throw bad("bad escape")
            }
        }
        throw bad("unterminated string")
    }
}
