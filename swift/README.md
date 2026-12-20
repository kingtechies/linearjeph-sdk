# LinearJephLof (Swift)

LOF (Layers of Fintech) client-side helpers for iOS, macOS, tvOS and watchOS apps (SwiftPM). Contract:
`docs/lof/CONTRACT.md` section 2 and 6, `docs/lof/CONTRACT-v2.md` sections F and Q.

> **`ljk_` API keys never go in apps.** This package has no HTTP client and no key handling on purpose: the app
> tokenises identifiers and collects device signals, sends them to YOUR backend, and your backend calls LOF
> (with the .NET, Java, Node, ... server SDKs). A key shipped in an app is public the day you release it.

## What is here

- `Lof.tokenize / normalize / mask / isToken` (`lofh1_` tokens). Raw BVN, NIN, phone, email and account numbers never leave the device.
- `Money` (`Int64` kobo, overflow-checked, `parse / format / allocate / feeBps`) and `Kobo`, a `Codable` that refuses fractions and strings.
- `Nuban.isValid / checkDigit`.
- `DeviceSignals`: builds the assess `device` object (`deviceJSON()`) and the mobile `prism/1` document (`prismView()`)
  from values the app passes in, plus the device token (`deviceToken()`, `lofh1_` over your own install id).
- Extras: `JailbreakHints` (scores observations the app collects), `KeychainPolicy` (storage rules as lintable data),
  `PiiRedactor` (log scrubbing), `SpkiPin` (certificate pin matching and pin-set validation).

```swift
import LinearJephLof

let token = try Lof.tokenize("bvn", "222-1234-5678")           // lofh1_...
let shown = try Lof.mask("phone", "08031234567")                // +234803****567
let kobo = try Money.parse("12.30")                             // 1230 (Int64)
Nuban.isValid(bankCode: "058", account: "0123456785")           // true

var signals = DeviceSignals(platform: "ios", osVersion: "17.4", appAttested: true,
                            timezoneId: "Africa/Lagos", timezoneOffsetMinutes: 60, deviceId: installId)
let verdict = JailbreakHints.assess(.init(suspiciousPathsFound: 0, debuggerAttached: false))  // app supplies the probes
JailbreakHints.apply(verdict, to: &signals)
let device = try signals.deviceJSON()      // goes in the `device` field of your backend's assess call
let prism = try signals.prismJSONString()  // send to your backend; it forwards to LOF bot classify/verify
```

## Prism mapping (provisional)

`PrismFieldMap` in `Sources/LinearJephLof/PrismMapping.swift` is the single place that maps device inputs to
`prism/1` wire fields. View names follow CONTRACT-v2 section Q (`declared`, `runtime`, `rendering`, `environment`,
`network`, `behaviour`, `challenge`) plus `mobile`. The field names inside each view are provisional until reconciled
with `apps/api-core/lofbot/prism/README.md`. Missing inputs are omitted from the wire (never zero-filled), values are
integers, booleans or strings only (no floats), and views with no inputs are left out.

## Keychain guidance

`KeychainPolicy` encodes: tokens and keys only in the Keychain, never `UserDefaults`, files or logs; a
`...ThisDeviceOnly` accessibility class so nothing leaves in a backup or iCloud Keychain; never
`kSecAttrAccessibleAlways`; biometric `SecAccessControl` for refresh tokens and signing keys (prefer a Secure Enclave
key); no `kSecAttrSynchronizable` on secrets. `KeychainPolicy.lint(...)` returns errors and warnings you can assert in tests.

## Crypto backend

`Hashing.swift` uses CryptoKit where it exists (Apple platforms) and `swift-crypto` elsewhere (Linux), selected by
`canImport(CryptoKit)` and a conditional dependency in `Package.swift`. swift-crypto is pinned exactly
(`5.4.0`, revision recorded in `Package.resolved`). **The CryptoKit branch has not been compiled here** (no Apple
toolchain on the build host); it is the one-line `SHA256.hash(data:)` that both libraries share.

## Build and test

```bash
./build.sh        # warns if the vectors copy drifted, then: swift test
```

75 tests: every `vectors.json` case that applies to a client (tokenize, invalid tokens, money parse/invalid/format,
allocate, fee, NUBAN, mask), plus device signals, Prism mapping, jailbreak hints, Keychain policy, redaction and pinning.
`Tests/LinearJephLofTests/Resources/vectors.json` is a copy of `docs/lof/vectors.json`; `build.sh` and the test
`testVectorsCopyMatchesDocsOrWarns` warn when they differ. Server-only vectors (webhook) are covered by the server SDKs.

### Toolchain used for the recorded run (user-local, no Docker, no sudo)

The Docker daemon was not available on the build host. The official swift.org toolchain was installed user-local:

| | |
|---|---|
| Swift | 6.4.4 (`swift-6.4.4-RELEASE`, Ubuntu 24.04 x86_64), `Target: x86_64-unknown-linux-gnu` |
| Archive | `https://download.swift.org/swift-6.4.4-release/ubuntu2404/swift-6.4.4-RELEASE/swift-6.4.4-RELEASE-ubuntu24.04.tar.gz` |
| Signature | detached `.sig` verified with `gpg --verify` against keys imported from `https://www.swift.org/keys/all-keys.asc`: Good signature from "Swift 6.x Release Signing Key", primary key fingerprint `52BB 7E3D E28A 71BE 22EC  05FF EF80 A866 B47A 981F` (gpg notes the key is not web-of-trust certified, as expected) |
| sha256 (computed) | `d43c5cd756284117b617ffc7a2bfa262073c2777eb13c26ef5f2fc68b6e28ef6` |
| Dependency | `swift-crypto` exact `5.4.0` |

The same sources target the pinned container `swift:6.4.4-noble` (tag only; digest not recorded because no daemon was
available to pull it). `Package.swift` uses `swift-tools-version:5.9`, so Swift 5.9 or newer toolchains read it;
swift-crypto 5.x may require a newer toolchain than 5.9 on Linux.

## License

MIT, see `LICENSE`.
