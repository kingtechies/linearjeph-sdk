# linearjeph_lof (Dart / Flutter)

LOF (Layers of Fintech) **client/mobile** SDK. Contract: `docs/lof/CONTRACT.md` section 6.

## `ljk_` API keys never go in mobile apps

This package has **no API key and no HTTP client to LOF, on purpose**. Anything shipped inside an app (APK, IPA,
web bundle) can be extracted, so a `ljk_` key placed there is a leaked key. The intended flow:

1. The app computes identifier tokens, masks, money and `DeviceSignals` locally.
2. The app sends them to **your own backend** over your normal authenticated API.
3. Your backend calls LOF with a server-side SDK (Node, Python, Go, Java, Rust, PHP, Ruby) and its `ljk_` key,
   using the app's data in the `identifiers` and `device` fields of the assess request.

Raw BVN, NIN, phone, email and account numbers should not leave the device unnecessarily: send `lofh1_` tokens.

## Use

```dart
import 'package:linearjeph_lof/linearjeph_lof.dart';

final token = tokenize('bvn', '222-1234-5678');       // lofh1_...
final shown = mask('phone', '08031234567');            // +234803****567
final clean = normalize('email', 'Jo.Hn+x@GoogleMail.com'); // john@gmail.com

final kobo = money.parse('12.30');                     // 1230 (int)
money.format(kobo);                                    // "12.30"
money.allocate(100, [1, 1, 1]);                        // [34, 33, 33]
money.feeBps(10000, 150);                              // 150
money.add(kobo, 5);                                    // throws MoneyOverflow when out of range

nuban.valid('058', '0123456785');                      // true

final signals = DeviceSignals(
  rooted: false,
  emulator: false,
  simChangedHours: 6,
  appAttested: true,
  newDevice: true,
  deviceId: installId,   // only its lofh1_ token appears in toJson()
);
await myBackend.post('/risk/device', signals.toJson());
```

`DeviceSignals.toJson()` keys: `token`, `new`, `rooted`, `emulator`, `sim_changed_hours`, `app_attested`.
Invalid input throws `FormatException` (identifiers, amounts) or `ArgumentError` (bad arguments).
On the Dart VM money is 64-bit `int`; compiled to JavaScript it is exact only to 2^53-1 and larger values throw
`MoneyOverflow`.

Not included here (server side only): PIN hashing, webhook verification, sealing and the API client.

## Test

```bash
dart pub get
dart test        # reads test/vectors.json, a copy of docs/lof/vectors.json (keep in sync)
dart analyze
```

Dependency pinned: `crypto 3.0.6` (dev: `test 1.25.8`).

## License

MIT, see `LICENSE`.
