# Changelog

## 1.7.0

Prophecy Oracle. New methods on the Prophecy client. The catalogue holds 134 tools for forecasting, decisions, patterns in your own data, customer psychology, search, industry playbooks, machines and robots, and the traditions a business chooses to use.

- `ask` takes a plain question and answers in everyday words; `start`, `quantum`, `physics`, `decide`, `patterns`, `learn`, `mind`, `seo`, `industry`, `machines`, `sky`, `cards`, `faith` and `craft` call one tool each.
- Any tool key in the live catalogue works, including keys added after this release.
- Results can be saved and read later. An idempotency key makes a retried save count once.
- `start.seer`: today's page from the Seer, which learns from the project's own sales every night: expected sales with a range, warnings, what to do this week, and how often it was right.
- A decision log: record a decision and what you expect, then its result, and see how good your forecasts are.
- Clear errors name the field to correct. Requests over the limit wait for the time the server asks for.

## 1.6.0

LOF v2. Client namespaces on `lj.lof`: `cases`, `reports` (STR/CTR drafts and downloads), `webhooks` (with `verify` for the `LOF-Signature` header), `screen` and `screen_lists`, `vault` (tokenize, detokenize, delete, stats, rotate; card numbers refused locally), `audit` (append, list, verify, export, and local `verify_chain`), `rules`, `bot`, `net`, `ai`. Breaking against the unreleased 1.5.0 build: `lj.lof.reports` is now the report-drafts namespace and your consortium reports are `lj.lof.consortium_reports`.

Hardening helpers in `Linearjeph::Lof`: `Jwt` (HS/RS/ES/EdDSA, strict algorithm allowlist, no `none`, no alg/key confusion, no `crit`, `kid` rotation, JWKS), `Session` and cookie options, `Refresh` rotation with reuse detection (pluggable store), `Csrf`, `Nonce`, `RequestSigning`, `Headers`, `Waf`, `Url.safe_outbound` (SSRF) and `Url.safe_redirect`.

Policy bundle: `Canonical` JSON, `Bundle` signature check, `BundleClient` (ETag, 60 s cache, replay protection) and the local `Policy` evaluator (routes, bans, geo/ASN, Tor/datacenter, bot and AI-agent policy, rate, hours, body size, WAF, challenge, assess). `Guard`, a Rack middleware (`Lof::Rack`) and a Rails controller concern (`Lof::Rails::Guarded`) with no Rack or Rails dependency. Fail-open by default.

Extras: `Kobo`, `KoboType`, `KoboValidator`, `RedactingFormatter` / `Redact`, `Idempotency` and `IdempotencyRack`. `Client` gains `last_headers` and `with_options` (internal) and `download` takes request headers. No new dependencies.

## 1.5.0

Adds LOF (Layers of Fintech): `Linearjeph::Lof` (`tokenize`, `normalize`, `mask`), `Lof::Money` (Integer kobo, Floats rejected, parse/format/allocate/fee_bps/add/sub), `Lof::Nuban`, `Lof::Crypto` (`hash_pin`/`verify_pin` scrypt via `OpenSSL::KDF`, `verify_webhook`, `seal`/`open` AES-256-GCM) and the `lj.lof` client (API key scope `lof`): `assess`, `outcome`, `check`, `report`, `posture`, `ledger_snapshot`, `sweep`, `policy_get/policy_put`, `overview` and reads, with `Idempotency-Key` and retries on writes.

Adds LJ Cards to the product client (API key scope `cards`, read only): `lj.cards.list`, `get(id)`, `transactions(id, limit:, offset:)`, and `lj.cards.pay(path, body, card_id:)` which adds `pay_with` and `ljcard_id` to an order you post and returns a `Linearjeph::ApprovalPending` (`.approval`) when the server answers HTTP 202 `approval_pending`. Cards cannot be created, funded, closed or revealed through the SDK. No changes to the Prophecy API.

## 1.4.0

Adds the Email Service to the product client: `lj.email.send(...)` (also `deliver`; attachments from file paths or bytes, `idempotency_key:` sent as the `Idempotency-Key` header), `lj.email.domains.list/create/get/verify/auto_dns/delete`, `lj.email.messages.list/get`, `lj.email.usage`, and an optional headers argument on `request`. Needs an API key with the `email` scope. No changes to the Prophecy API.

## 1.3.0

Adds the product API client `Linearjeph::Client` (also `LinearJeph::Client`): `fix`, `shield`, `ops`, `models`, `agents` and `comply` namespaces, a generic `request`, `whoami`, a typed `ApiError`, GET retries (429 and 5xx, honours Retry-After), `fix.wait` and `shield.gate`. `Linearjeph::VERSION` is now defined. No changes to the Prophecy API.

## 1.2.0

First release. Prophecy growth intelligence for Ruby 3.0+: event, payment, subscription and feature tracking, Rack middleware (Rails and Sinatra route templates), a local codebase scanner (manifest only, never source code), history import, and report, refresh, live and embed calls. CLI: `prophecy scan` and `prophecy import`. New groups `quantum` (quantum algorithms, simulated on our servers) and `physics` (physics of business), the `start.topics` list, and `ask` now also takes a `topic` in place of a question.

