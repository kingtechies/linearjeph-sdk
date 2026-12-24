# LinearJeph.Lof (.NET 8)

LOF (Layers of Fintech) SDK for .NET 8. Base class library only: no NuGet dependencies in the runtime packages
(`xunit` is used for tests only). Contract: `docs/lof/CONTRACT.md` and `docs/lof/CONTRACT-v2.md`.

| Package | What |
|---|---|
| `LinearJeph.Lof` | tokens, normalise, mask, `Money` (long kobo, checked), `Nuban`, `LofCrypto`, `LofClient`, JWT / session / refresh / CSRF / nonce / request signing, security headers, WAF heuristics, `SafeOutbound`, `SafeRedirect`, audit chain verify, policy bundle client and evaluator |
| `LinearJeph.Lof.AspNetCore` | `LofMiddleware` (references `Microsoft.AspNetCore.App`), `PiiRedactingLoggerProvider` |

> `LofClient` and its `ljk_` API key are for **servers only**. Never put the key in a browser or mobile app.

## Prophecy: ask in your own words (servers only)

Type a question the way you would say it out loud. You do not need to know any business or technical words. The answer comes in everyday language: what it is, what it means, what to do next and how far to rely on it.

```csharp
using LinearJeph.Prophecy;

using var p = ProphecyClient.FromEnv(); // LINEARJEPH_SECRET_KEY
var res = await p.AskAsync("Should I raise my price?");
Console.WriteLine($"{res.Plain?.Means} {res.Plain?.Next} {res.Plain?.Trust}");
```

Also `ReportAsync`, `RefreshAsync`, `LiveAsync`, `OracleToolsAsync` and `OracleAsync(tool, input, save)`. Errors are `LofException` (Status, Code, Message) and never contain your key or input; 429, 5xx and network errors are retried. Any tool: pass its key, from `ToolKeys` or as a plain string, so a tool added later works without an upgrade. It needs a project secret key (`ljp_sk_...`), which must stay on your server.

Decision log (saved forecasts checked against what happened): `DecisionsAsync(status)`, `CreateDecisionAsync(fields, idempotencyKey)`, `UpdateDecisionAsync(id, changes)`; `AskAsync(question, traditions)`. Saved writes carry an `Idempotency-Key` (1 to 200 printable characters without spaces; a random one unless you pass your own) that retries reuse; the same key with different content is refused with 409 `idempotency_conflict`.

`ask` also takes an optional list of traditions it may suggest from (none means business tools only). That choice can reveal religion, so do not store or log it. In place of a question, pass a topic key from `start.topics`: `AskTopicAsync("runway")`.

Compatibility promise: every result carries a `version`. Within result version 1.x, fields and tools are only added, never renamed or removed. This SDK ignores fields it does not know and keeps the whole answer in `raw`.

Astrology, tarot and craft tools are traditions for reflection, not evidence. Before sending rows that point to people (learning, pattern and payment tools), replace names, emails and account numbers with a keyed hash and leave out anything you do not need.

There is no Prophecy tracking, scanner, middleware or command line in this package.

## Build and test

```bash
./build.sh            # warns if the vectors copy drifted, then: dotnet test
```

Tests: 347 test cases (every `vectors.json` case, the client against a local `HttpListener`, helpers, middleware).
`tests/LinearJeph.Lof.Tests/Resources/vectors.json` is a copy of `docs/lof/vectors.json`; `build.sh` and the test
`VectorsCopyMatchesDocsOrWarns` warn when they differ.

### Toolchain used for the recorded run (user-local, no Docker, no sudo)

The SDK was installed for one user from Microsoft's official release metadata (`https://builds.dotnet.microsoft.com/dotnet/release-metadata/8.0/releases.json`):

| | |
|---|---|
| SDK | 8.0.428 (`linux-x64`), runtime 8.0.34 |
| Archive | `https://builds.dotnet.microsoft.com/dotnet/Sdk/8.0.428/dotnet-sdk-8.0.428-linux-x64.tar.gz` |
| sha512 (published, verified) | `33212bb99a2bf003973d41106c7e8fe94208a12958ff601d4a476be379403c85a7dc9183a6ec64dfb44ded7102965be09f35add1758e68e9251bae7891d7b7bf` |
| sha256 (computed) | `6f8b64ef9644b11bcab6748ebfec088d2ae4868df26204bb2354c3ada0f09cbe` |
| Test packages (exact) | `Microsoft.NET.Test.Sdk [17.11.1]`, `xunit [2.9.2]`, `xunit.runner.visualstudio [2.8.2]` |

The same code builds in the pinned container `mcr.microsoft.com/dotnet/sdk:8.0` (tag and digest not recorded: no
daemon was available to pull it; run `docker pull` and record the digest in your release notes).

## Use

```csharp
using LinearJeph.Lof;

// Identifiers never leave your system raw: send tokens.
var token = Identifiers.Tokenize("bvn", "222-1234-5678");        // lofh1_...
var shown = Identifiers.Mask("phone", "08031234567");             // +234803****567

// Money is a long of kobo. Arithmetic is checked (OverflowException).
long kobo = Money.Parse("12.30");                                  // 1230
string text = Money.Format(kobo);                                  // "12.30"
long[] parts = Money.Allocate(100, 1, 1, 1);                       // 34, 33, 33
long fee = Money.FeeBps(10_000, 150);                              // 150
Nuban.Valid("058", "0123456785");                                  // true

// Server-side client (HttpClient). FromEnv() reads LJ_API_KEY and LJ_BASE_URL.
using var lof = LofClient.FromEnv();
var decision = await lof.AssessAsync(new JsonObject {
    ["event"] = "transfer", ["event_id"] = "evt_123",             // event_id is also the Idempotency-Key
    ["user_ref"] = "cus_42", ["amount_kobo"] = 250_000L,
    ["identifiers"] = new JsonArray(new JsonObject { ["kind"] = "bvn", ["token"] = token }) });
```

`LofClient` covers every v1 endpoint (`StatusAsync`, `AssessAsync`, `OutcomeAsync`, `CheckAsync`, `ReportAsync`,
`PolicyGet/PutAsync`, `PostureAsync`, `LedgerSnapshotAsync`, `SweepAsync`, `ContestAsync`, ...) and v2 through
sub-clients: `Cases`, `Reports`, `Webhooks`, `ScreenAsync` / `ScreenLists`, `Vault`, `Audit`, `Rules`, `Bot`, `Net`
(routes, bundle key, events, blocks, bans, indicators, intel), `Edge`, `Ai`. Any other path: `CallAsync`.
Every write sends an `Idempotency-Key` (generated once and reused across retries). GETs and writes retry on 429, 5xx
and network errors with exponential backoff and `Retry-After` (3 retries by default). Errors raise `LofException`
(`Status`, `Code`). `http://` base URLs are refused except for localhost. A money field (`*_kobo`, `amount`, `balance`,
`fee`, `total`) holding a float is refused before the request is sent. `CheckAsync` refuses anything that is not a
`lofh1_` token.

## PIN hashing: verified by .NET and Java

`LofCrypto.HashPin` uses PBKDF2-SHA256 via `Rfc2898DeriveBytes.Pbkdf2`, 600000 iterations, 16-byte salt:

```
pbkdf2-sha256$600000$<salt_b64>$<hash_b64>      (standard padded base64)
```

This is the same format as the Java SDK. It is verified in both directions: the test suite verifies a hash produced
by the Java SDK and a known-answer vector (cross-checked with Python `hashlib.pbkdf2_hmac`); the Java SDK verifies the
same known-answer string. The scrypt hashes written by the Node/Python/Go/PHP/Ruby/Rust/Dart SDKs are a different format
and `VerifyPin` returns false for them. Do not share one PIN column between a .NET/Java service and a service using
those SDKs. Verify is constant time and refuses stored iteration counts above 5,000,000.

Other crypto: `VerifyWebhook(secret, body, header, nowUnix, toleranceS = 300)` for `LOF-Signature: t=<unix>,v1=<hex>`
(also `LofClient.WebhooksApi.Verify`), `Seal(key32, plaintext, aad)` / `Open(...)` with `AesGcm`, output
`lofe1.<nonce_b64>.<ct_b64>`, standard padded base64. A value sealed by the Java SDK opens here.

## Hardening helpers (CONTRACT-v2 section J)

- `Jwt.Verify(token, keys, new JwtOptions { Algorithms = new[] {"RS256"}, Issuer, Audience, MaxAge, LeewaySeconds })`:
  required algorithm allowlist, `none` never accepted (any case, and refused even when listed), the key type must fit
  the alg (an HS256 token verified against an RSA key is rejected: no alg/key confusion), `crit`, `jku`, `jwk`, `x5u`,
  `x5c` and duplicate header keys are rejected, tokens over 8 KiB are rejected, `kid` rotation, leeway 0 to 60 s.
  `Jwt.Sign` for HS256, RS256, ES256. EdDSA is verify-only (`JwtKey.FromPublicPem` / `FromEd25519Public`, managed Ed25519 since the .NET 8 BCL has none). HS256 secrets must be at least 32 bytes; RSA at least 2048 bits.
- `SessionTokens.Sign/Verify` (`lofs1.<payload>.<mac>`, vectors-v2 format), request signing header `t=<unix>,v1=<hex>`, `Cookies.Build` (Secure, HttpOnly, SameSite=Lax, `__Host-` rules enforced).
- `RefreshTokens.Issue/Rotate` with `IRefreshStore` (in-memory store included): replaying a spent token revokes the family.
- `Csrf.Issue/Verify/VerifyDoubleSubmit`, `Nonce.Check(INonceStore, ...)`, `RequestSigning.Sign/Verify`.
- `SecurityHeaderBuilder.Secure(...)`: nonce CSP, HSTS, nosniff, referrer, permissions, frame, COOP/CORP.
- `Waf.Inspect(...)`: SQLi / XSS / traversal / command-injection heuristics, report-only unless `BlockMode`.
- `SafeOutbound.Check(url, resolver)` (scheme allowlist, DNS resolve, private/loopback/link-local/metadata/CGNAT refused;
  connect to the returned address to avoid rebinding) and `SafeRedirect.Check(target, allowedHosts)`.
- `AuditChain.VerifyChain(events)` recomputes the section D hash chain locally.

## Policy bundle (sections O, P, R)

`PolicyBundle.Verify` checks `hex(HMAC-SHA256(utf8(bundle_key), canonical(bundle without signature)))` (sorted keys,
no spaces, UTF-8, integers only). `BundleCache` fetches `net/policy-bundle` with ETag revalidation (60 s) and keeps the
last good bundle if a refresh fails. `BundleEvaluator.Evaluate(BundleRequest)` matches the first route (`*` one
segment, `**` remainder) and applies bans, then the route rules in section O order, returning `Allow`, `Challenge`
(401, `LOF-Challenge: required`), `Block` (403), `RateLimited` (429, `Retry-After`) or `Tarpit`, always with a request id.

Assumptions to reconcile with the server (the contract leaves these open): ban objects are
`{kind, value, action, scope?, expires_at?}`; Tor/datacenter ranges are plain CIDR strings under `intel.tor_cidrs`,
`intel.datacenter_cidrs` or `intel.datacenter_cidrs_compact`.

## ASP.NET Core

```csharp
builder.Services.AddLof(o => {
    o.Client = LofClient.FromEnv();
    o.Bundle = new BundleCache(o.Client, Environment.GetEnvironmentVariable("LOF_BUNDLE_KEY")!);
    o.AssessRequestFactory = (ctx, ev) => new JsonObject { ["event"] = ev, ["event_id"] = ctx.TraceIdentifier,
                                                           ["user_ref"] = ctx.User.Identity?.Name ?? "anon" };
    o.FailOpen = true;                                  // default: log a warning and let the request through
});
app.UseForwardedHeaders();                              // so RemoteIpAddress is the client, not the proxy
app.UseLof();
```

The middleware sets `LOF-Request-Id`, applies security headers, enforces the body limit, evaluates the bundle,
runs the WAF (report-only by default), checks CSRF double-submit on unsafe methods when configured, calls `assess`
(800 ms timeout) on routes whose rule has `assess_event`, and acts on `deny` (403), `step_up` (401 + `LOF-Step-Up`),
`review` (allowed through by default; `BlockOnReview`). The assess result is in `HttpContext.Items["lof.decision"]`.
Probe events are batched to `net/events` through a bounded drop-on-full queue when `ReportProbeEvents` is on.

## Extras (section M)

- `KoboJsonConverter` (System.Text.Json): kobo fields accept integer JSON numbers only.
- `MoneyGuard.AssertNoFloatMoney`: applied automatically by `LofClient` to every request body.
- `MoneyAudit.FindFloatMoney(assembly)`: reflection test that finds `decimal`/`double`/`float` money properties in your models.
  An EF Core `ValueConverter` is deliberately not shipped, to keep the package dependency-free: use `MoneyAudit` in a unit
  test over your entity assembly and map money to `long`.
- `PiiRedactor` and `PiiRedactingLoggerProvider` (ILogger): BVN/NIN-shaped numbers, phones, emails, card-length digits,
  `ljk_`/`whsec_`/`lofbk_` keys and JWTs are scrubbed before they reach a log sink.
- `LofEventReporter`: bounded probe-event queue for section O.

## License

MIT, see `LICENSE`.
