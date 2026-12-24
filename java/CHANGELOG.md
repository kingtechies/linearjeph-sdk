# Changelog

## 1.2.0

Prophecy Oracle. New package `cc.linearjeph.prophecy`. The catalogue holds 134 tools for forecasting, decisions, patterns in your own data, customer psychology, search, industry playbooks, machines and robots, and the traditions a business chooses to use.

- `ask` takes a plain question and answers in everyday words; `start`, `quantum`, `physics`, `decide`, `patterns`, `learn`, `mind`, `seo`, `industry`, `machines`, `sky`, `cards`, `faith` and `craft` call one tool each.
- Any tool key in the live catalogue works, including keys added after this release.
- Results can be saved and read later. An idempotency key makes a retried save count once.
- `start.seer`: today's page from the Seer, which learns from the project's own sales every night: expected sales with a range, warnings, what to do this week, and how often it was right.
- A decision log: record a decision and what you expect, then its result, and see how good your forecasts are.
- Clear errors name the field to correct. Requests over the limit wait for the time the server asks for.

Aligned with the shared vectors `docs/lof/vectors-v2.json` and `docs/lof/vectors-v2-firewall.json` (all pass).
- Breaking wire changes: `Session` tokens are `lofs1.<b64url(canonical {exp,iat,v})>.<mac>`; `Csrf` tokens are
  `<24-char nonce>.<mac over "lofcsrf1|session|nonce">`; `RequestSigning` uses one `LOF-Signature: t=<unix>,v1=<hex>`
  header over `lofreq1\nMETHOD\npath\nt\nsha256(body)` and `verify(...)` takes that header value.
- New `Firewall`: pure port of the server evaluator (`lofwall/evaluate.py`). `PolicyBundle.evaluate` now delegates to
  it, so reasons are the server codes (`ip_deny`, `bot_block`, `waf_block`, `indicator`, ...), `**` matches an empty
  remainder, paths match case-insensitively, `intel.indicators` are `{type,value,expires_at}`, and `allow`, `bans`,
  `lockdown`, `vpatch`, `ai_agent_uas`, route `mode`/`money` are honoured.
- `Jwt.JwtException.code()` returns the contract codes (`jwt_expired`, `jwt_claim`, ...).

## 1.1.0

LOF v2 (docs/lof/CONTRACT-v2.md). Still zero dependencies; Java 17.

Added
- Client namespaces for every section F endpoint: `cases()`, `reportDrafts()`, `webhooks()`, `screen(...)`,
  `screenLists()`, `vault()`, `audit()`, `rules()`, plus `createBundleKey()`, `policyBundle(etag)`, `netEvents(...)`,
  `netBlocks()`. `DELETE` support, raw text responses (exports, downloads), and JSON array responses are wrapped as
  `{"results": [...]}`. v1 `reports()` (consortium reports) is unchanged.
- `AuditChain` (`verifyChain`, `next`, `hash`) and `Canonical` JSON (sorted by code point, no spaces, integers only).
- Section J helpers: `Jwt` (HS256, RS256, ES256, EdDSA via the JCA, strict allowlist, no `none`, key-type check,
  `crit` and oversize rejected, `kid` rotation, `exp` required), `Session`, `Cookies`, `RefreshTokens` (rotation and
  reuse detection with a pluggable `Store`), `Csrf`, `Nonce`, `RequestSigning`, `SecureHeaders`, `Waf`, `Urls`
  (`safeOutbound` with DNS resolution and non-public address refusal, `safeRedirect`), `Ip`.
- `PolicyBundle` (signature per section R, route matching, evaluation in the section O order), `BundleSource`
  (ETag cache, fail-open), `RateLimiter`, `Agents` (AI agent, bot and scanner-path signatures).
- `LofGuard`: framework-neutral guard that takes a `GuardRequest` and returns a `Decision`.
- Optional adapters in `src/adapters/` (not in the default build): `LofServletFilter`, `LofSpringFilter`.
- Extras: `Redactor` (PII and secret redaction for logs), `MoneyJdbc` (integer kobo only), `IdempotencyGuard`.
- `build.sh -cp <jars>` compiles the adapters when the servlet API (and spring-web) are on the classpath.
- New groups `quantum` (quantum algorithms, simulated on our servers) and `physics` (physics of business), the `start.topics` list, and `ask` now also takes a `topic` in place of a question.

## 1.0.0

Initial release: tokens, money, NUBAN, PIN hashing, webhook verification, sealing, and the v1 client.
