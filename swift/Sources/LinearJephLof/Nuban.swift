/// NUBAN check digit: weights 3,7,3,3,7,3,3,7,3,3,7,3,3,7,3 over bank(6)+serial(9).
public enum Nuban {
    private static let weights = [3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3]

    private static func digits(_ s: String, lengths: [Int]) -> Bool {
        let u = Array(s.unicodeScalars)
        return lengths.contains(u.count) && u.allSatisfy { $0.value >= 0x30 && $0.value <= 0x39 }
    }

    /// Pads a 3-digit bank code to 6 digits; nil when the code is not 3 or 6 digits.
    static func padBank(_ code: String) -> String? {
        guard digits(code, lengths: [3, 6]) else { return nil }
        return code.unicodeScalars.count == 3 ? "000" + code : code
    }

    public static func checkDigit(bankCode: String, serial9: String) throws -> Int {
        guard let bank = padBank(bankCode) else { throw LofError.invalid("bank code") }
        guard digits(serial9, lengths: [9]) else { throw LofError.invalid("serial") }
        let s = Array((bank + serial9).unicodeScalars)
        var sum = 0
        for i in 0..<15 { sum += Int(s[i].value - 0x30) * weights[i] }
        return (10 - sum % 10) % 10
    }

    public static func isValid(bankCode: String, account: String) -> Bool {
        guard padBank(bankCode) != nil, digits(account, lengths: [10]) else { return false }
        let a = Array(account.unicodeScalars)
        let serial = String(String.UnicodeScalarView(a[0..<9]))
        guard let cd = try? checkDigit(bankCode: bankCode, serial9: serial) else { return false }
        return cd == Int(a[9].value - 0x30)
    }
}
