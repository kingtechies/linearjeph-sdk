/// Keychain storage guidance as data, so it can be linted in tests and in code review. No Security framework import:
/// the constants are the exact names of the `kSecAttrAccessible*` values, spelled as strings.
///
/// Rules this encodes:
/// - Store tokens, keys and PIN-derived secrets only in the Keychain, never in UserDefaults, plists, files or logs.
/// - Use a `...ThisDeviceOnly` class so the item never leaves the device in a backup or iCloud Keychain.
/// - Never use `kSecAttrAccessibleAlways` (deprecated; readable while locked).
/// - Gate high-value items (refresh token, signing key) behind biometrics with `SecAccessControl` (`.biometryCurrentSet`).
/// - Do not set `kSecAttrSynchronizable` on secrets.
/// - Never put a `ljk_` LOF API key in an app, in the Keychain or anywhere else: keys belong on your server.
public enum KeychainPolicy {
    public enum Accessibility: String, Sendable, CaseIterable {
        case whenPasscodeSetThisDeviceOnly = "kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly"
        case whenUnlockedThisDeviceOnly = "kSecAttrAccessibleWhenUnlockedThisDeviceOnly"
        case afterFirstUnlockThisDeviceOnly = "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly"
        case whenUnlocked = "kSecAttrAccessibleWhenUnlocked"
        case afterFirstUnlock = "kSecAttrAccessibleAfterFirstUnlock"
        case always = "kSecAttrAccessibleAlways"
        case alwaysThisDeviceOnly = "kSecAttrAccessibleAlwaysThisDeviceOnly"
    }

    public enum ItemKind: Sendable {
        case sessionToken          // short-lived access token
        case refreshToken
        case signingKey
        case deviceIdentifier      // your own install id (becomes a lofh1_ device token)
        case cachedProfile         // non-secret display data: prefer a file with Data Protection
    }

    public struct Recommendation: Equatable, Sendable {
        public let accessibility: Accessibility
        public let requireBiometry: Bool
        public let synchronizable: Bool
        public let note: String
    }

    public struct Issue: Equatable, Sendable {
        public enum Severity: String, Sendable { case error, warning }
        public let severity: Severity
        public let message: String
    }

    public static func recommendation(for kind: ItemKind) -> Recommendation {
        switch kind {
        case .sessionToken:
            return .init(accessibility: .whenUnlockedThisDeviceOnly, requireBiometry: false, synchronizable: false, note: "Short TTL; re-issue via refresh.")
        case .refreshToken:
            return .init(accessibility: .whenPasscodeSetThisDeviceOnly, requireBiometry: true, synchronizable: false, note: "Rotate on every use; revoke the family on reuse.")
        case .signingKey:
            return .init(accessibility: .whenPasscodeSetThisDeviceOnly, requireBiometry: true, synchronizable: false, note: "Prefer a Secure Enclave key (kSecAttrTokenIDSecureEnclave) over an exportable one.")
        case .deviceIdentifier:
            return .init(accessibility: .afterFirstUnlockThisDeviceOnly, requireBiometry: false, synchronizable: false, note: "Survives reinstall only if you want it to; treat a missing id as a new device.")
        case .cachedProfile:
            return .init(accessibility: .afterFirstUnlockThisDeviceOnly, requireBiometry: false, synchronizable: false, note: "Not a secret: still keep PII out of it.")
        }
    }

    /// Lints a proposed configuration for a secret.
    public static func lint(accessibility: Accessibility, synchronizable: Bool, biometryProtected: Bool, kind: ItemKind) -> [Issue] {
        var issues: [Issue] = []
        switch accessibility {
        case .always, .alwaysThisDeviceOnly:
            issues.append(.init(severity: .error, message: "kSecAttrAccessibleAlways is deprecated and readable while the device is locked"))
        case .whenUnlocked, .afterFirstUnlock:
            issues.append(.init(severity: .error, message: "use a ThisDeviceOnly class so the secret is excluded from backups and iCloud Keychain"))
        default: break
        }
        if synchronizable { issues.append(.init(severity: .error, message: "do not synchronise secrets through iCloud Keychain")) }
        let rec = recommendation(for: kind)
        if rec.requireBiometry && !biometryProtected {
            issues.append(.init(severity: .warning, message: "protect this item with SecAccessControl (.biometryCurrentSet) or a device passcode requirement"))
        }
        if accessibility == .afterFirstUnlockThisDeviceOnly && (kind == .refreshToken || kind == .signingKey) {
            issues.append(.init(severity: .warning, message: "afterFirstUnlock keeps the item readable on a locked device after the first unlock; prefer WhenPasscodeSetThisDeviceOnly"))
        }
        return issues
    }

    /// True when nothing in `lint` is an error.
    public static func isAcceptable(accessibility: Accessibility, synchronizable: Bool, biometryProtected: Bool, kind: ItemKind) -> Bool {
        !lint(accessibility: accessibility, synchronizable: synchronizable, biometryProtected: biometryProtected, kind: kind).contains { $0.severity == .error }
    }

    /// Rejects values that look like a LOF server key; such a value must never be stored on a device.
    public static func containsServerKey(_ value: String) -> Bool { value.contains("ljk_") }
}
