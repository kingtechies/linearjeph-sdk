# Changelog

## 1.7.0

Prophecy Oracle. New methods on the `prophecy` client. The catalogue holds 134 tools for forecasting, decisions, patterns in your own data, customer psychology, search, industry playbooks, machines and robots, and the traditions a business chooses to use.

- `ask` takes a plain question and answers in everyday words; `start`, `quantum`, `physics`, `decide`, `patterns`, `learn`, `mind`, `seo`, `industry`, `machines`, `sky`, `cards`, `faith` and `craft` call one tool each.
- Any tool key in the live catalogue works, including keys added after this release.
- Results can be saved and read later. An idempotency key makes a retried save count once.
- `start.seer`: today's page from the Seer, which learns from the project's own sales every night: expected sales with a range, warnings, what to do this week, and how often it was right.
- A decision log: record a decision and what you expect, then its result, and see how good your forecasts are.
- Clear errors name the field to correct. Requests over the limit wait for the time the server asks for.

## 1.6.0

LOF v2 (CONTRACT-v2 §F, §J, §O, §R). Standard library only, no new modules.

- `products`: every §F client method (`Cases`, `Case`, `CaseAssign/Note/Resolve`, `ReportSTR/CTR/Drafts/Download`, `Webhooks*`, `Screen*`, `Vault*`, `Audit*`, `Rules`/`Rule*`, `BotClassify/BotVerify/BotOverview`, `PolicyBundle` with ETag, `BundleKeyCreate`, `NetEvents`, `Bans`/`Ban*`, `Routes`/`Route*`, `AIInspect`, `AIToolGuard`), the local `VerifyChain` and webhook verification with the `LOF-Signature` header (`Lof.VerifyWebhook`, `VerifyLofWebhook`, `ReadLofWebhook`). Hot-path calls (`BotClassify`, `BotVerify`, `NetEvents`) make one attempt and never retry.
- `lof` helpers (§J): `VerifyJWT`/`SignJWT` (HS256, RS256, ES256, EdDSA; strict algorithm allowlist, never `none`, key type must match the algorithm, `crit` and oversized tokens refused, `kid` rotation, leeway capped at 60 s), signed sessions (`SignSession`/`VerifySession`), `BuildCookie` (`__Host-` prefix), refresh rotation with reuse detection (`IssueRefresh`/`RotateRefresh`, pluggable `RefreshStore`), HMAC-bound CSRF (`IssueCSRF`/`VerifyCSRF`/`VerifyCSRFPair`), nonce replay protection (`CheckNonce`), request signing (`SignRequest`/`VerifyRequest`), `SecureHeaders` (nonce CSP, HSTS and the rest), the score-based `WAF`, `SafeOutbound` (SSRF guard: the dialer `Control` hook refuses private, loopback, link-local and metadata addresses at connect time, so DNS rebinding fails) with `CheckOutboundURL`, and `SafeRedirect`.
- Policy bundle: canonical JSON (§R), `ParseBundle` (HMAC-SHA256 signature check), `Bundle.Decide` (the server evaluator: §O rule order, bans and allow list from §P, stable `decision`/`rule`/`reason` codes), `MatchPattern`, `MemoryRateLimiter` and `BundleClient` (ETag, 60 s cache, version rollback refused, last good copy kept on errors, fail open).
- New package `lof/guard`: a `net/http` guard middleware that enforces exactly what `Bundle.Decide` returns (local limiter counts feed `rate_ip_count`/`rate_account_count`, WAF heuristics feed `waf_hit`; challenge 401 + `LOF-Challenge: required`, block 403, rate_limited 429 + Retry-After, bot/agent blocks tarpitted); error codes are the evaluator reasons. `Config.Identifiers` is gone (the server has no identifier ban kind) (`guard.New`, `Middleware`, `Serve`) combining bundle evaluation, bot classify, pass verification, assess, headers, WAF, CSRF, rate limits, body limit, slow-request deadline, tarpit and batched events in a goroutine with a bounded channel. Fails open by default. Short adapter snippets for chi, gin and echo are in the package doc (none of them is imported).
- Extras (§M): `guard.Idempotency` middleware, `lof.VerifyPINOrDummy`/`CheckPINStrength`/`PINLockout`, `lof.NewRedactHandler` (PII-redacting `slog` handler), `lof.Kobo`/`NullKobo` (`database/sql` money scanner that refuses floats) and `guard.AssessInterceptor` (gRPC-shaped unary interceptor with no grpc import).
- Conformance with `docs/lof/vectors-v2.json` and `vectors-v2-firewall.json` (all cases): `Bundle.Decide(Request)` is the server evaluator (`lofwall/evaluate.py`) with `lockdown`, `vpatch`, `ai_agent_uas`, route `mode`/`money`, object allow list, `scope` and `intel.indicators`; `GlobMatch` (case-insensitive, `/api/**` matches `/api`); session tokens are `lofs1.<payload>.<mac>`, CSRF and request signing use the shared formats (`SignRequest` no longer takes a nonce; `VerifyRequest` returns a replay key for `CheckNonce`); new `ErrJWTUnknownKID`, `ErrJWTKeyMismatch`, `ErrJWTMaxAge` refine the existing JWT errors.
- Version constants are 1.6.0.

## 1.5.0

Adds LOF (Layers of Fintech): the `lof` package (`Tokenize`, `Normalize`, `Mask`, integer-kobo money with overflow checks, NUBAN, `HashPIN`/`VerifyPIN` scrypt, `VerifyWebhook`, `Seal`/`Open` AES-256-GCM; standard library only, scrypt implemented from RFC 7914) and the `c.Lof` client in `products` (API key scope `lof`): `Assess`, `Outcome`, `Check`, `Report`, `Posture`, `LedgerSnapshot`, `Sweep`, `PolicyGet/PolicyPut`, `Overview` and reads, with `Idempotency-Key` and retries on writes.

Adds LJ Cards to the `products` client (API key scope `cards`, read only): `c.Cards.List/Get/Transactions`, and `c.Cards.Pay(ctx, path, body, cardID)` which adds `pay_with=ljcard` and `ljcard_id` to an order you post and returns `PayResult.Pending` (`*ApprovalPending`) when the server answers HTTP 202 `approval_pending`. Cards cannot be created, funded, closed or revealed through the SDK. `cmd/lj` is unchanged.

## 1.4.0

Adds the Email Service to the `products` client: `c.Email.Send(ctx, products.Message{...})` (attachments from `AttachmentFromFile` or `AttachmentFromBytes`, `IdempotencyKey` sent as the `Idempotency-Key` header), `c.Email.Domains.List/Create/Get/Verify/AutoDNS/Delete`, `c.Email.Messages.List/Get`, `c.Email.Usage`, and `RequestWithHeaders`. `cmd/lj` gets `lj email send` (exit 1 when the message is rejected: unverified domain, plan limit, rate limit, suspended; 2 for usage, auth and API errors). Needs an API key with the `email` scope.

## 1.3.0

Adds the product API client in the new `products` subpackage: `products.New(products.Options{...})` with the `Fix`, `Shield`, `Ops`, `Models`, `Agents` and `Comply` namespaces, a generic `Request`, `Whoami`, a typed `*ApiError`, GET retries (429 and 5xx, honours Retry-After), `Fix.Wait` and `Shield.Gate`. Adds a small `lj` command for CI (`whoami`, `shield gate`, `fix run --wait`) in `cmd/lj`. No changes to the existing API.

## 1.2.0

Adds Prophecy (growth intelligence) in the new `prophecy` subpackage: event, payment and feature tracking, `prophecy.Middleware`, a local codebase scanner (`prophecy.Scan`, manifest only, never source), history import, and report, refresh, live and embed calls. CLI: `go run github.com/kingtechies/linearjeph-sdk/go/prophecy/cmd/prophecy scan [dir] [--send]`. No changes to the existing API.

## 1.1.0

Adds metrics, structured logs, tracing, cron check-ins, release and deploy markers and health checks. `monitor` now sends start, ok and fail check-ins with the run duration. Full notes: docs/sdk/CHANGELOG.md. New groups `quantum` (quantum algorithms, simulated on our servers) and `physics` (physics of business), the `start.topics` list, and `ask` now also takes a `topic` in place of a question.

## 1.0.0

Error tracking, performance transactions, heartbeats and dependency reporting.
