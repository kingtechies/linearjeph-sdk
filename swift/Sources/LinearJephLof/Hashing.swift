import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

enum Hashing {
    static func sha256Hex(_ s: String) -> String {
        sha256Hex(Data(s.utf8))
    }

    static func sha256Hex(_ d: Data) -> String {
        SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined()
    }

    static func sha256(_ d: Data) -> Data {
        Data(SHA256.hash(data: d))
    }
}
