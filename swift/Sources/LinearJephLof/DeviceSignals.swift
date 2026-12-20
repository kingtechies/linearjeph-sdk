import Foundation

/// Device risk signals collected in the iOS/macOS app, from values the app passes in.
///
/// The app sends `deviceJSON()` / `prismView()` to the fintech's OWN backend, which forwards them to LOF
/// (`device` field of an assess call; Prism views to bot classify/verify). This package never talks to LOF and never
/// holds an API key: `ljk_` keys never go in apps.
public struct DeviceSignals: Equatable, Sendable {
    // declared
    public var platform: String?
    public var osVersion: String?
    public var deviceModel: String?
    public var appVersion: String?
    public var locale: String?
    // runtime
    public var rooted: Bool
    public var debuggerAttached: Bool?
    public var hookingDetected: Bool?
    public var appAttested: Bool?
    public var emulator: Bool
    // rendering
    public var gpuName: String?
    public var gpuFamily: String?
    // environment
    public var timezoneId: String?
    public var timezoneOffsetMinutes: Int?
    public var regionCode: String?
    public var screenWidthPx: Int?
    public var screenHeightPx: Int?
    public var scalePercent: Int?
    public var batteryPresent: Bool?
    public var sensorCount: Int?
    // network
    public var vpnActive: Bool?
    public var proxyConfigured: Bool?
    public var connectionType: String?
    public var rttMs: Int?
    // behaviour
    public var timeToFirstTouchMs: Int?
    public var touchCount: Int?
    public var keystrokeCount: Int?
    public var pasteOnCredentialField: Bool?
    public var touchEntropyMilliBits: Int?
    // challenge
    public var powSolveMs: Int?
    public var challengeAgeMs: Int?
    // mobile
    public var simChangedHours: Int?
    public var newDevice: Bool
    public var installAgeDays: Int?
    public var buildFingerprintHash: String?
    /// Opaque device id (for example your own install id). Only its `lofh1_` token leaves the device.
    public var deviceId: String?

    public init(
        platform: String? = nil, osVersion: String? = nil, deviceModel: String? = nil, appVersion: String? = nil, locale: String? = nil,
        rooted: Bool = false, debuggerAttached: Bool? = nil, hookingDetected: Bool? = nil, appAttested: Bool? = nil, emulator: Bool = false,
        gpuName: String? = nil, gpuFamily: String? = nil,
        timezoneId: String? = nil, timezoneOffsetMinutes: Int? = nil, regionCode: String? = nil,
        screenWidthPx: Int? = nil, screenHeightPx: Int? = nil, scalePercent: Int? = nil, batteryPresent: Bool? = nil, sensorCount: Int? = nil,
        vpnActive: Bool? = nil, proxyConfigured: Bool? = nil, connectionType: String? = nil, rttMs: Int? = nil,
        timeToFirstTouchMs: Int? = nil, touchCount: Int? = nil, keystrokeCount: Int? = nil, pasteOnCredentialField: Bool? = nil, touchEntropyMilliBits: Int? = nil,
        powSolveMs: Int? = nil, challengeAgeMs: Int? = nil,
        simChangedHours: Int? = nil, newDevice: Bool = false, installAgeDays: Int? = nil, buildFingerprintHash: String? = nil,
        deviceId: String? = nil
    ) {
        self.platform = platform; self.osVersion = osVersion; self.deviceModel = deviceModel; self.appVersion = appVersion; self.locale = locale
        self.rooted = rooted; self.debuggerAttached = debuggerAttached; self.hookingDetected = hookingDetected; self.appAttested = appAttested; self.emulator = emulator
        self.gpuName = gpuName; self.gpuFamily = gpuFamily
        self.timezoneId = timezoneId; self.timezoneOffsetMinutes = timezoneOffsetMinutes; self.regionCode = regionCode
        self.screenWidthPx = screenWidthPx; self.screenHeightPx = screenHeightPx; self.scalePercent = scalePercent
        self.batteryPresent = batteryPresent; self.sensorCount = sensorCount
        self.vpnActive = vpnActive; self.proxyConfigured = proxyConfigured; self.connectionType = connectionType; self.rttMs = rttMs
        self.timeToFirstTouchMs = timeToFirstTouchMs; self.touchCount = touchCount; self.keystrokeCount = keystrokeCount
        self.pasteOnCredentialField = pasteOnCredentialField; self.touchEntropyMilliBits = touchEntropyMilliBits
        self.powSolveMs = powSolveMs; self.challengeAgeMs = challengeAgeMs
        self.simChangedHours = simChangedHours; self.newDevice = newDevice; self.installAgeDays = installAgeDays
        self.buildFingerprintHash = buildFingerprintHash; self.deviceId = deviceId
    }

    /// `lofh1_` device token, or nil when no device id was supplied. Throws for an empty or over-long id.
    public func deviceToken() throws -> String? {
        guard let id = deviceId else { return nil }
        return try Lof.tokenize("device", id)
    }

    /// The `device` object of an assess request: `token`, `new`, `rooted`, `emulator`, `sim_changed_hours`, `app_attested`.
    public func deviceJSON() throws -> JSONValue {
        .object([
            "token": try deviceToken().map(JSONValue.string) ?? .null,
            "new": .bool(newDevice),
            "rooted": .bool(rooted),
            "emulator": .bool(emulator),
            "sim_changed_hours": simChangedHours.map { .int(Int64($0)) } ?? .null,
            "app_attested": appAttested.map(JSONValue.bool) ?? .null,
        ])
    }

    /// The mobile `prism/1` document: `{schema, views:{declared?, runtime?, ...}}`. Views with no inputs are omitted.
    public func prismView() -> JSONValue {
        let values: [String: JSONValue?] = [
            "platform": platform.map(JSONValue.string), "osVersion": osVersion.map(JSONValue.string),
            "deviceModel": deviceModel.map(JSONValue.string), "appVersion": appVersion.map(JSONValue.string), "locale": locale.map(JSONValue.string),
            "rooted": .bool(rooted), "debuggerAttached": debuggerAttached.map(JSONValue.bool), "hookingDetected": hookingDetected.map(JSONValue.bool),
            "appAttested": appAttested.map(JSONValue.bool), "emulator": .bool(emulator),
            "gpuName": gpuName.map(JSONValue.string), "gpuFamily": gpuFamily.map(JSONValue.string),
            "timezoneId": timezoneId.map(JSONValue.string), "timezoneOffsetMinutes": Self.i(timezoneOffsetMinutes), "regionCode": regionCode.map(JSONValue.string),
            "screenWidthPx": Self.i(screenWidthPx), "screenHeightPx": Self.i(screenHeightPx), "scalePercent": Self.i(scalePercent),
            "batteryPresent": batteryPresent.map(JSONValue.bool), "sensorCount": Self.i(sensorCount),
            "vpnActive": vpnActive.map(JSONValue.bool), "proxyConfigured": proxyConfigured.map(JSONValue.bool),
            "connectionType": connectionType.map(JSONValue.string), "rttMs": Self.i(rttMs),
            "timeToFirstTouchMs": Self.i(timeToFirstTouchMs), "touchCount": Self.i(touchCount), "keystrokeCount": Self.i(keystrokeCount),
            "pasteOnCredentialField": pasteOnCredentialField.map(JSONValue.bool), "touchEntropyMilliBits": Self.i(touchEntropyMilliBits),
            "powSolveMs": Self.i(powSolveMs), "challengeAgeMs": Self.i(challengeAgeMs),
            "simChangedHours": Self.i(simChangedHours), "newDevice": .bool(newDevice), "installAgeDays": Self.i(installAgeDays),
            "buildFingerprintHash": buildFingerprintHash.map(JSONValue.string),
        ]
        var views: [String: [String: JSONValue]] = [:]
        for (prop, maybe) in values {
            guard let v = maybe, let m = PrismFieldMap.fields[prop] else { continue }
            views[m.view, default: [:]][m.key] = v
        }
        // `rooted`, `emulator` and `newDevice` are always known booleans; do not let them alone create a "view" the
        // backend would treat as evidence of a real signal source when nothing else was supplied.
        var out: [String: JSONValue] = [:]
        for name in PrismFieldMap.views { if let v = views[name], !v.isEmpty { out[name] = .object(v) } }
        return .object(["schema": .string(PrismFieldMap.schema), "views": .object(out)])
    }

    private static func i(_ v: Int?) -> JSONValue? { v.map { .int(Int64($0)) } }

    /// Compact JSON text of `prismView()` with sorted keys, ready to send to your backend.
    public func prismJSONString() throws -> String {
        prismView().canonical()
    }
}
