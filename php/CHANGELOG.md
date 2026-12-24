# Changelog

## 1.7.0

Prophecy Oracle. New methods on `Prophecy\Client`. The catalogue holds 134 tools for forecasting, decisions, patterns in your own data, customer psychology, search, industry playbooks, machines and robots, and the traditions a business chooses to use.

- `ask` takes a plain question and answers in everyday words; `start`, `quantum`, `physics`, `decide`, `patterns`, `learn`, `mind`, `seo`, `industry`, `machines`, `sky`, `cards`, `faith` and `craft` call one tool each.
- Any tool key in the live catalogue works, including keys added after this release.
- Results can be saved and read later. An idempotency key makes a retried save count once.
- `start.seer`: today's page from the Seer, which learns from the project's own sales every night: expected sales with a range, warnings, what to do this week, and how often it was right.
- A decision log: record a decision and what you expect, then its result, and see how good your forecasts are.
- Clear errors name the field to correct. Requests over the limit wait for the time the server asks for.

Aligned with the shared vectors (`docs/lof/vectors-v2.json`, `vectors-v2-firewall.json`). Breaking wire changes: session token is `lofs1.<b64url {exp,iat,v}>.<mac>`, CSRF mac input is `lofcsrf1|sid|nonce` (18 byte nonce), request signing is one `LOF-Signature: t=<unix>,v1=<hex>` header (no nonce header; a `NonceStore` dedupes signatures). `JwtException::$reason` carries the stable `jwt_*` code. `Policy::decide()` ports the server evaluator (bans by route id, `allow`, lockdown, vpatch, money kill switch, report mode, `ai_agent_uas`); `Policy::globMatch()` follows the server glob. Bundle `allowlist` is still read as a fallback by `Policy::evaluate()`.

## 1.6.0

LOF v2. Client namespaces on `$lj->lof`: `cases`, `reports` (STR/CTR drafts and downloads), `webhooks` (with `verify()` for the `LOF-Signature` header), `screen()` and `screenLists`, `vault` (tokenize, detokenize, delete, stats, rotate; card numbers refused locally), `audit` (append, list, verify, export, and local `AuditApi::verifyChain()`), `rules`, `bot`, `net`, `ai`. `$lj->lof->reports()` still lists your consortium reports (also `consortiumReports()`); `$lj->lof->reports` is now the report-drafts namespace.

Hardening helpers in `LinearJeph\Lof`: `Jwt` (HS/RS/ES/EdDSA, strict algorithm allowlist, no `none`, no alg/key confusion, no `crit`, `kid` rotation, JWKS), `Session` and cookie options, `Refresh` rotation with reuse detection (pluggable `RefreshStore`), `Csrf`, `Nonce`, `RequestSigning`, `Headers`, `Waf`, `Url::safeOutbound()` (SSRF) and `Url::safeRedirect()`.

Policy bundle: `Canonical` JSON, `Bundle` signature check, `BundleClient` (ETag, 60 s cache, replay protection) and the local `Policy` evaluator (routes, bans, geo/ASN, Tor/datacenter, bot and AI-agent policy, rate, hours, body size, WAF, challenge, assess). `Guard` with `Guard::handle()`, `Psr15Middleware`, a Laravel middleware (`Laravel\LofGuard`) and a service provider that exists only when Laravel does. Fail-open by default.

Extras: `Kobo`, Laravel `KoboRule` and `KoboCast`, `Redact` (Monolog processor), `Idempotency` with `IdempotencyStore`, `ApcuStore`. `Products\Client` gains `lastHeaders()` and `withOptions()` (internal) and `download()` takes request headers. No new dependencies.

## 1.5.0

Adds LOF (Layers of Fintech): `LinearJeph\Lof\Lof` (`tokenize`, `normalize`, `mask`), `Money` (integer kobo, floats rejected, overflow throws), `Nuban`, `Crypto` (`hashPin`/`verifyPin` with argon2id or bcrypt, PHP-verified only; `verifyWebhook`; `seal`/`open` AES-256-GCM) and the `$lj->lof` client (API key scope `lof`): `assess`, `outcome`, `check`, `report`, `posture`, `ledgerSnapshot`, `sweep`, `policyGet/policyPut`, `overview` and reads, with `Idempotency-Key` and retries on writes.

Adds LJ Cards to the product client (API key scope `cards`, read only): `$lj->cards->list()`, `get($id)`, `transactions($id, $limit, $offset)`, and `$lj->cards->pay($path, $body, $cardId)` which adds `pay_with` and `ljcard_id` to an order you post and returns an `ApprovalPending` (`->approval`) when the server answers HTTP 202 `approval_pending`. Cards cannot be created, funded, closed or revealed through the SDK. No changes to the Prophecy API.

## 1.4.0

Adds the Email Service to the product client: `$lj->email->send([...])` (attachments from file paths or bytes, `idempotency_key` sent as the `Idempotency-Key` header), `$lj->email->domains->list/create/get/verify/autoDns/delete`, `$lj->email->messages->list/get`, `$lj->email->usage()`, and an optional `$headers` argument on `request()`. Needs an API key with the `email` scope. No changes to the Prophecy API.

## 1.3.0

Adds the product API client `LinearJeph\Products\Client`: `fix`, `shield`, `ops`, `models`, `agents` and `comply` namespaces, a generic `request()`, `whoami()`, a typed `ApiError`, GET retries (429 and 5xx, honours Retry-After), `fix->wait()` and `shield->gate()`. The Composer autoloader now maps `LinearJeph\` as well as `Linearjeph\`. No changes to the Prophecy API.

## 1.2.0

First release. Prophecy growth intelligence for PHP 8.1+: event, payment, subscription and feature tracking, request middleware (PSR-15 style and Laravel), a local codebase scanner (manifest only, never source code), history import, and report, refresh, live and embed calls. CLI: `bin/prophecy`. New groups `quantum` (quantum algorithms, simulated on our servers) and `physics` (physics of business), the `start.topics` list, and `ask` now also takes a `topic` in place of a question.

