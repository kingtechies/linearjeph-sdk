# linearjeph_lof (Dart / Flutter)

LOF (Layers of Fintech) **client/mobile** SDK. Contract: `docs/lof/CONTRACT.md` section 6.

## Prophecy: ask in your own words (servers only)

Type a question the way you would say it out loud. You do not need to know any business or technical words. The answer comes in everyday language: what it is, what it means, what to do next and how far to rely on it.

```dart
import 'package:linearjeph_lof/prophecy_server.dart'; // Dart backends only

final p = ProphecyClient.fromEnv(); // LINEARJEPH_SECRET_KEY
final res = await p.ask('Should I raise my price?');
print('${res.plain?.means} ${res.plain?.next} ${res.plain?.trust}');
p.close();
```

Also `report`, `refresh`, `live`, `oracleTools` and `oracle(tool, input: ..., save: ...)`. Errors are `ProphecyException` and never contain your key or input; 429, 5xx and network errors are retried. Any tool: pass its key, from `ToolKeys` or as a plain string, so a tool added later works without an upgrade. It needs a project secret key (`ljp_sk_...`), which must stay on your server. **Never import this in a Flutter or other client app.** It is not exported by the main library, and the client refuses to start inside Flutter, on Android and on iOS. That check is a safety net, not a way to protect a key already compiled into an app.

Decision log (saved forecasts checked against what happened): `decisions(status)`, `createDecision(fields, idempotencyKey: ...)`, `updateDecision(id, changes)`; `ask(question, traditions: ...)`. Saved writes carry an `Idempotency-Key` (1 to 200 printable characters without spaces; a random one unless you pass your own) that retries reuse; the same key with different content is refused with 409 `idempotency_conflict`.

`ask` also takes an optional list of traditions it may suggest from (none means business tools only). That choice can reveal religion, so do not store or log it. In place of a question, pass a topic key from `start.topics`: `ask(null, topic: 'runway')`.

Compatibility promise: every result carries a `version`. Within result version 1.x, fields and tools are only added, never renamed or removed. This SDK ignores fields it does not know and keeps the whole answer in `raw`.

Astrology, tarot and craft tools are traditions for reflection, not evidence. Before sending rows that point to people (learning, pattern and payment tools), replace names, emails and account numbers with a keyed hash and leave out anything you do not need.

There is no Prophecy tracking, scanner, middleware or command line in this package.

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
