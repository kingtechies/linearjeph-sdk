import XCTest
import Foundation
@testable import LinearJephLof

enum Vectors {
    static let doc: [String: Any] = {
        guard let url = Bundle.module.url(forResource: "vectors", withExtension: "json", subdirectory: "Resources"),
              let data = try? Data(contentsOf: url),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { fatalError("vectors.json missing from test resources") }
        return obj
    }()

    static func rows(_ key: String) -> [[String: Any]] { (doc[key] as? [[String: Any]]) ?? [] }
}

final class VectorTests: XCTestCase {
    /// Warns (never fails) when the resource copy drifted from docs/lof/vectors.json.
    func testVectorsCopyMatchesDocsOrWarns() throws {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        var master: URL?
        for _ in 0..<8 {
            let cand = dir.appendingPathComponent("docs/lof/vectors.json")
            if FileManager.default.fileExists(atPath: cand.path) { master = cand; break }
            dir = dir.deletingLastPathComponent()
        }
        guard let master else { print("WARNING: docs/lof/vectors.json not found; drift not checked"); return }
        let mine = Bundle.module.url(forResource: "vectors", withExtension: "json", subdirectory: "Resources")!
        if try Data(contentsOf: master) != Data(contentsOf: mine) {
            let msg = "WARNING: Tests/LinearJephLofTests/Resources/vectors.json has DRIFTED from docs/lof/vectors.json. Re-copy it.\n"
            FileHandle.standardError.write(Data(msg.utf8))
            print(msg)
        }
    }

    func testTokenizeVectors() throws {
        let rows = Vectors.rows("tokenize"); XCTAssertEqual(rows.count, 13)
        for r in rows {
            let kind = r["kind"] as! String, value = r["value"] as! String
            XCTAssertEqual(try Lof.normalize(kind, value), r["normalized"] as? String, "\(kind) \(value)")
            XCTAssertEqual(try Lof.tokenize(kind, value), r["token"] as? String, "\(kind) \(value)")
            XCTAssertTrue(Lof.isToken(r["token"] as! String))
        }
    }

    func testTokenizeInvalidVectors() {
        let rows = Vectors.rows("tokenize_invalid"); XCTAssertEqual(rows.count, 6)
        for r in rows {
            XCTAssertThrowsError(try Lof.tokenize(r["kind"] as! String, r["value"] as! String), "\(r)")
        }
    }

    func testMoneyParseVectors() throws {
        for r in Vectors.rows("money_parse") {
            XCTAssertEqual(try Money.parse(r["input"] as! String), (r["kobo"] as! NSNumber).int64Value, "\(r)")
        }
    }

    func testMoneyParseInvalidVectors() {
        let list = Vectors.doc["money_parse_invalid"] as! [String]
        XCTAssertEqual(list.count, 9)
        for s in list { XCTAssertThrowsError(try Money.parse(s), "'\(s)'") }
    }

    func testMoneyFormatVectors() {
        for r in Vectors.rows("money_format") {
            XCTAssertEqual(Money.format((r["kobo"] as! NSNumber).int64Value), r["text"] as? String)
        }
    }

    func testAllocateVectors() throws {
        for r in Vectors.rows("allocate") {
            let total = (r["total"] as! NSNumber).int64Value
            let ratios = (r["ratios"] as! [NSNumber]).map { $0.int64Value }
            let want = (r["parts"] as! [NSNumber]).map { $0.int64Value }
            let got = try Money.allocate(total, ratios)
            XCTAssertEqual(got, want)
            XCTAssertEqual(got.reduce(0, +), total)
        }
    }

    func testFeeVectors() throws {
        for r in Vectors.rows("fee_bps") {
            XCTAssertEqual(try Money.feeBps((r["amount_kobo"] as! NSNumber).int64Value, (r["bps"] as! NSNumber).int64Value), (r["fee_kobo"] as! NSNumber).int64Value)
        }
    }

    func testNubanVectors() {
        let rows = Vectors.rows("nuban"); XCTAssertEqual(rows.count, 9)
        for r in rows {
            XCTAssertEqual(Nuban.isValid(bankCode: r["bank_code"] as! String, account: r["account"] as! String), r["valid"] as? Bool, "\(r)")
        }
    }

    func testMaskVectors() throws {
        for r in Vectors.rows("mask") {
            XCTAssertEqual(try Lof.mask(r["kind"] as! String, r["value"] as! String), r["masked"] as? String)
        }
    }
}

final class VectorsV2Tests: XCTestCase {
    static let v2: [String: Any] = {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let cand = dir.appendingPathComponent("docs/lof/vectors-v2.json")
            if let d = try? Data(contentsOf: cand), let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] { return o }
            dir = dir.deletingLastPathComponent()
        }
        fatalError("docs/lof/vectors-v2.json not found")
    }()

    /// Raw `input`/`canonical` text pairs; Foundation would lose int/float distinction, so parse with our own parser.
    func testCanonicalJsonVectors() throws {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        var text = ""
        for _ in 0..<8 {
            if let t = try? String(contentsOf: dir.appendingPathComponent("docs/lof/vectors-v2.json"), encoding: .utf8) { text = t; break }
            dir = dir.deletingLastPathComponent()
        }
        let doc = try JSONValue.parse(text)
        guard case .array(let cases)? = doc["canonical_json"] else { return XCTFail("canonical_json missing") }
        XCTAssertEqual(cases.count, 5)
        for c in cases {
            guard let input = c["input"], case .string(let want)? = c["canonical"] else { return XCTFail() }
            XCTAssertEqual(input.canonical(), want)
        }
        guard case .array(let bad)? = doc["canonical_json_invalid"] else { return XCTFail() }
        for b in bad {
            guard case .string(let raw)? = b["input_json"] else { return XCTFail() }
            XCTAssertThrowsError(try JSONValue.parse(raw), raw)
        }
    }
}
