import XCTest
import Foundation
@testable import LinearJephLof

final class MoneyTests: XCTestCase {
    func testAddOverflowThrows() { XCTAssertThrowsError(try Money.add(Int64.max, 1)) { XCTAssertEqual($0 as? LofError, .overflow) } }
    func testSubOverflowThrows() { XCTAssertThrowsError(try Money.sub(Int64.min, 1)) }
    func testMulOverflowThrows() { XCTAssertThrowsError(try Money.mul(Int64.max, 2)) }
    func testAddWorks() { XCTAssertEqual(try Money.add(1230, 5), 1235) }
    func testFormatMinValue() { XCTAssertEqual(Money.format(Int64.min), "-92233720368547758.08") }
    func testFeeOverflowThrows() { XCTAssertThrowsError(try Money.feeBps(Int64.max, 10_000)) }
    func testAllocateZeroRatiosThrows() { XCTAssertThrowsError(try Money.allocate(10, [0, 0])) }
    func testAllocateNegativeThrows() { XCTAssertThrowsError(try Money.allocate(-1, [1, 1])) }
    func testAllocateLargeTotalExact() throws {
        let total: Int64 = 999_999_999_999_999_999
        let parts = try Money.allocate(total, [1, 1, 1])
        XCTAssertEqual(parts.reduce(0, +), total)
        XCTAssertEqual(parts, [333_333_333_333_333_333, 333_333_333_333_333_333, 333_333_333_333_333_333])
    }
    func testParseTooLongThrows() { XCTAssertThrowsError(try Money.parse("12345678901234567")) }
    func testParseUnicodeDigitsRejected() { XCTAssertThrowsError(try Money.parse("\u{0661}\u{0662}")) }
    func testParseNegativeZero() { XCTAssertEqual(try Money.parse("-0"), 0) }
}

final class KoboCodableTests: XCTestCase {
    private struct Dto: Codable { let amount: Kobo }
    func testDecodesInteger() throws { XCTAssertEqual(try JSONDecoder().decode(Dto.self, from: Data(#"{"amount":1230}"#.utf8)).amount.value, 1230) }
    func testRejectsFraction() { XCTAssertThrowsError(try JSONDecoder().decode(Dto.self, from: Data(#"{"amount":12.5}"#.utf8))) }
    func testRejectsString() { XCTAssertThrowsError(try JSONDecoder().decode(Dto.self, from: Data(#"{"amount":"12"}"#.utf8))) }
    func testEncodesInteger() throws { XCTAssertEqual(String(decoding: try JSONEncoder().encode(Dto(amount: Kobo(5))), as: UTF8.self), #"{"amount":5}"#) }
}

final class IdentifierTests: XCTestCase {
    func testMaskUnknownKindThrows() { XCTAssertThrowsError(try Lof.mask("ip", "1.2.3.4")) }
    func testUnknownKindThrows() { XCTAssertThrowsError(try Lof.normalize("passport", "x")) { XCTAssertEqual($0 as? LofError, .unknownKind("passport")) } }
    func testIsTokenShape() {
        XCTAssertFalse(Lof.isToken("lofh1_abc"))
        XCTAssertFalse(Lof.isToken("lofh1_" + String(repeating: "A", count: 64)))
        XCTAssertTrue(Lof.isToken("lofh1_" + String(repeating: "a", count: 64)))
    }
    func testIpv4LeadingZeroRejected() { XCTAssertThrowsError(try Lof.normalize("ip", "01.2.3.4")) }
    func testIpv6DoubleCompressionRejected() { XCTAssertThrowsError(try Lof.normalize("ip", "1::2::3")) }
    func testIpv6TripleColonRejected() { XCTAssertThrowsError(try Lof.normalize("ip", ":::1")) }
    func testIpv6Loopback() { XCTAssertEqual(try Lof.normalize("ip", "0:0:0:0:0:0:0:1"), "::1") }
    func testIpv6V4Tail() { XCTAssertEqual(try Lof.normalize("ip", "::ffff:1.2.3.4"), "::ffff:102:304") }
    func testDeviceTooLongRejected() { XCTAssertThrowsError(try Lof.normalize("device", String(repeating: "x", count: 257))) }
    func testEmailTwoAtsRejected() { XCTAssertThrowsError(try Lof.normalize("email", "a@b@c.com")) }
    func testNubanBadSerialThrows() { XCTAssertThrowsError(try Nuban.checkDigit(bankCode: "058", serial9: "12")) }
    func testNubanCheckDigit() { XCTAssertEqual(try Nuban.checkDigit(bankCode: "058", serial9: "012345678"), 5) }
    func testNubanTwoDigitBankInvalid() { XCTAssertFalse(Nuban.isValid(bankCode: "58", account: "0123456785")) }
    func testPhoneWithPlusAndSpaces() { XCTAssertEqual(try Lof.normalize("phone", "+234 (803) 123-4567"), "2348031234567") }
    func testPhoneWrongPrefixRejected() { XCTAssertThrowsError(try Lof.normalize("phone", "07031234567x9")) }
    func testAccountTwoSeparatorsRejected() { XCTAssertThrowsError(try Lof.normalize("account", "058:012-3456789")) }
}

final class DeviceSignalsTests: XCTestCase {
    func testDeviceTokenIsHashedNeverRaw() throws {
        let s = DeviceSignals(deviceId: "a1b2c3-device")
        XCTAssertEqual(try s.deviceToken(), "lofh1_b201480ddf856e18efcb5feaabb627380effd54cd266b8644d2c933989627fe7")
        let json = try s.prismJSONString() + String(describing: try s.deviceJSON())
        XCTAssertFalse(json.contains("a1b2c3-device"))
    }

    func testDeviceJSONShapeMatchesAssessDeviceObject() throws {
        let s = DeviceSignals(rooted: true, appAttested: true, emulator: false, simChangedHours: 3, newDevice: true, deviceId: "d1")
        let j = try s.deviceJSON()
        XCTAssertEqual(j["new"], .bool(true)); XCTAssertEqual(j["rooted"], .bool(true)); XCTAssertEqual(j["emulator"], .bool(false))
        XCTAssertEqual(j["sim_changed_hours"], .int(3)); XCTAssertEqual(j["app_attested"], .bool(true))
        XCTAssertEqual(j["token"], .string(try Lof.tokenize("device", "d1")))
    }

    func testDeviceJSONNullsWhenUnknown() throws {
        let j = try DeviceSignals().deviceJSON()
        XCTAssertEqual(j["token"], .null); XCTAssertEqual(j["sim_changed_hours"], .null); XCTAssertEqual(j["app_attested"], .null)
    }

    func testEmptyDeviceIdThrows() { XCTAssertThrowsError(try DeviceSignals(deviceId: "  ").deviceToken()) }

    func testPrismSchemaAndOnlyKnownViews() {
        let p = DeviceSignals(platform: "ios", osVersion: "17.4", timezoneId: "Africa/Lagos", timezoneOffsetMinutes: 60, simChangedHours: 2).prismView()
        XCTAssertEqual(p["schema"], .string("prism/1"))
        guard case .object(let views)? = p["views"] else { return XCTFail("views") }
        XCTAssertTrue(Set(views.keys).isSubset(of: Set(PrismFieldMap.views)))
        XCTAssertEqual(views["declared"]?["platform"], .string("ios"))
        XCTAssertEqual(views["environment"]?["tz_offset_min"], .int(60))
        XCTAssertEqual(views["mobile"]?["sim_changed_hours"], .int(2))
    }

    func testPrismOmitsViewsWithNoInputs() {
        guard case .object(let views)? = DeviceSignals().prismView()["views"] else { return XCTFail("views") }
        XCTAssertNil(views["behaviour"]); XCTAssertNil(views["network"]); XCTAssertNil(views["rendering"]); XCTAssertNil(views["challenge"])
    }

    func testPrismBehaviourAndChallengeViews() {
        let p = DeviceSignals(timeToFirstTouchMs: 420, touchCount: 31, keystrokeCount: 12, pasteOnCredentialField: false, touchEntropyMilliBits: 3400, powSolveMs: 910, challengeAgeMs: 4000).prismView()
        XCTAssertEqual(p["views"]?["behaviour"]?["ttfi_ms"], .int(420))
        XCTAssertEqual(p["views"]?["behaviour"]?["paste_credential"], .bool(false))
        XCTAssertEqual(p["views"]?["challenge"]?["pow_solve_ms"], .int(910))
    }

    func testEveryMappedFieldLandsInADeclaredView() {
        for (prop, m) in PrismFieldMap.fields { XCTAssertTrue(PrismFieldMap.views.contains(m.view), prop) }
        XCTAssertEqual(PrismFieldMap.fields.count, Set(PrismFieldMap.fields.values.map { "\($0.view).\($0.key)" }).count, "wire keys must be unique")
    }

    func testPrismJSONStringIsSortedAndFloatFree() throws {
        let s = try DeviceSignals(platform: "ios", rttMs: 41).prismJSONString()
        XCTAssertTrue(s.hasPrefix("{\"schema\":\"prism/1\",\"views\":{"))
        XCTAssertFalse(s.contains("."), "no decimal points expected: \(s)")
    }

    func testNoApiKeyAnywhere() throws {
        let s = try DeviceSignals(platform: "ios", deviceId: "x").prismJSONString()
        XCTAssertFalse(s.contains("ljk_"))
        XCTAssertTrue(KeychainPolicy.containsServerKey("ljk_" + "abcdef"))
    }
}

final class JailbreakHintsTests: XCTestCase {
    func testCleanDevice() { let v = JailbreakHints.assess(.init()); XCTAssertEqual(v.score, 0); XCTAssertEqual(v.level, .clean); XCTAssertTrue(v.reasons.isEmpty) }
    func testSingleWeakSignalIsLow() { let v = JailbreakHints.assess(.init(symlinkedSystemDirs: true)); XCTAssertEqual(v.level, .low) }
    func testPathsAndCydiaIsHigh() { let v = JailbreakHints.assess(.init(suspiciousPathsFound: 2, cydiaSchemeOpenable: true)); XCTAssertEqual(v.level, .high); XCTAssertTrue(v.jailbroken) }
    func testSandboxEscapeAloneIsHigh() { XCTAssertEqual(JailbreakHints.assess(.init(sandboxEscapeWrite: true)).level, .high) }
    func testFridaPortIsHigh() { XCTAssertEqual(JailbreakHints.assess(.init(fridaPortOpen: true)).level, .high) }
    func testDebuggerIsMedium() { let v = JailbreakHints.assess(.init(debuggerAttached: true)); XCTAssertEqual(v.level, .medium); XCTAssertTrue(v.debugged); XCTAssertFalse(v.jailbroken) }
    func testScoreClampedTo100() { XCTAssertEqual(JailbreakHints.assess(.init(suspiciousPathsFound: 9, cydiaSchemeOpenable: true, sandboxEscapeWrite: true, injectedDylibCount: 3, fridaPortOpen: true)).score, 100) }
    func testApplyFoldsIntoSignals() {
        var s = DeviceSignals()
        JailbreakHints.apply(JailbreakHints.assess(.init(sandboxEscapeWrite: true, injectedDylibCount: 1, debuggerAttached: true, runningOnSimulator: true)), to: &s)
        XCTAssertTrue(s.rooted); XCTAssertEqual(s.debuggerAttached, true); XCTAssertEqual(s.hookingDetected, true); XCTAssertTrue(s.emulator)
    }
    func testApplyDoesNotClearExistingFlags() { var s = DeviceSignals(rooted: true); JailbreakHints.apply(JailbreakHints.assess(.init()), to: &s); XCTAssertTrue(s.rooted) }
}

final class KeychainPolicyTests: XCTestCase {
    func testRefreshTokenRecommendation() {
        let r = KeychainPolicy.recommendation(for: .refreshToken)
        XCTAssertEqual(r.accessibility, .whenPasscodeSetThisDeviceOnly); XCTAssertTrue(r.requireBiometry); XCTAssertFalse(r.synchronizable)
    }
    func testAlwaysIsAnError() { XCTAssertFalse(KeychainPolicy.isAcceptable(accessibility: .always, synchronizable: false, biometryProtected: true, kind: .sessionToken)) }
    func testSynchronizableSecretIsAnError() { XCTAssertFalse(KeychainPolicy.isAcceptable(accessibility: .whenUnlockedThisDeviceOnly, synchronizable: true, biometryProtected: true, kind: .sessionToken)) }
    func testNonThisDeviceOnlyIsAnError() { XCTAssertFalse(KeychainPolicy.isAcceptable(accessibility: .whenUnlocked, synchronizable: false, biometryProtected: false, kind: .sessionToken)) }
    func testRecommendedConfigurationPasses() {
        for kind in [KeychainPolicy.ItemKind.sessionToken, .refreshToken, .signingKey, .deviceIdentifier, .cachedProfile] {
            let r = KeychainPolicy.recommendation(for: kind)
            XCTAssertTrue(KeychainPolicy.lint(accessibility: r.accessibility, synchronizable: r.synchronizable, biometryProtected: r.requireBiometry, kind: kind).isEmpty, "\(kind)")
        }
    }
    func testMissingBiometryIsAWarningOnly() {
        let issues = KeychainPolicy.lint(accessibility: .whenPasscodeSetThisDeviceOnly, synchronizable: false, biometryProtected: false, kind: .signingKey)
        XCTAssertEqual(issues.map(\.severity), [.warning])
    }
    func testAccessibilityNamesAreRealConstants() { XCTAssertTrue(KeychainPolicy.Accessibility.allCases.allSatisfy { $0.rawValue.hasPrefix("kSecAttrAccessible") }) }
}

final class RedactorAndPinTests: XCTestCase {
    func testRedactsEverything() {
        let s = PiiRedactor.redact("bvn 22212345678 phone 08031234567 mail ada@example.ng key ljk_" + "abcdefgh12345678 card 4111111111111111")
        for leak in ["22212345678", "08031234567", "ada@", "abcdefgh12345678", "4111111111111111"] { XCTAssertFalse(s.contains(leak), leak) }
    }
    func testLeavesPlainText() { XCTAssertEqual(PiiRedactor.redact("transfer ok id=abc"), "transfer ok id=abc") }
    func testIdempotent() { let a = PiiRedactor.redact("x 22212345678"); XCTAssertEqual(PiiRedactor.redact(a), a) }
    func testRedactsJwt() { XCTAssertTrue(PiiRedactor.redact("t eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijk").contains("[jwt-redacted]")) }

    func testPinOfKnownBytes() {
        // SHA-256 of the empty string, base64.
        XCTAssertEqual(SpkiPin.pin(forSubjectPublicKeyInfo: Data()), "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=")
    }
    func testPinMatching() {
        let a = SpkiPin.pin(forSubjectPublicKeyInfo: Data("a".utf8)), b = SpkiPin.pin(forSubjectPublicKeyInfo: Data("b".utf8))
        XCTAssertTrue(SpkiPin.matches(presentedPin: a, allowed: [b, a]))
        XCTAssertFalse(SpkiPin.matches(presentedPin: a, allowed: [b]))
        XCTAssertFalse(SpkiPin.matches(presentedPin: "", allowed: [a]))
    }
    func testPinSetNeedsBackup() {
        let a = SpkiPin.pin(forSubjectPublicKeyInfo: Data("a".utf8)), b = SpkiPin.pin(forSubjectPublicKeyInfo: Data("b".utf8))
        XCTAssertTrue(SpkiPin.validate([a]).contains(.tooFewPins))
        XCTAssertTrue(SpkiPin.validate([a, b]).isEmpty)
        XCTAssertTrue(SpkiPin.validate([a, "short"]).contains(.malformedPin("short")))
        XCTAssertTrue(SpkiPin.validate([a, a]).contains(.duplicatePin(a)))
    }
}
