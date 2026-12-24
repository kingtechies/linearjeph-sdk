# Changelog

## 1.2.0

Prophecy Oracle. New `prophecy` module. The catalogue holds 134 tools for forecasting, decisions, patterns in your own data, customer psychology, search, industry playbooks, machines and robots, and the traditions a business chooses to use.

- `ask` takes a plain question and answers in everyday words; `start`, `quantum`, `physics`, `decide`, `patterns`, `learn`, `mind`, `seo`, `industry`, `machines`, `sky`, `cards`, `faith` and `craft` call one tool each.
- Any tool key in the live catalogue works, including keys added after this release.
- Results can be saved and read later. An idempotency key makes a retried save count once.
- `start.seer`: today's page from the Seer, which learns from the project's own sales every night: expected sales with a range, warnings, what to do this week, and how often it was right.
- A decision log: record a decision and what you expect, then its result, and see how good your forecasts are.
- Clear errors name the field to correct. Requests over the limit wait for the time the server asks for.

- Policy bundle and guard now follow the server (`lofwall/evaluate.py`): new `firewall` module (`evaluate`,
  `EvalRequest`), bundle fields `bans`, `allow`, `lockdown`, `vpatch`, `ai_agent_uas`, route `mode` and `money`,
  stable `rule` and `reason` codes, `**` matches an empty remainder, case-insensitive globs, 503 fail-closed.
  Tarpit is no longer produced; bot policy `allow_verified` blocks `bot`; `ai_agents` challenges ignore
  `challenge_passed`.
- Wire formats follow `docs/lof/vectors-v2.json`: session `lofs1.<b64u {exp,iat,v}>.<mac>`, CSRF MAC over
  `lofcsrf1|session|nonce`, request signing over `lofreq1\nMETHOD\npath\nt\nsha256(body)`, JWT error codes
  (`JwtError::code`, new `KeyMismatch`), a key without `kid` accepts any token `kid`.

## 1.1.0

- Client: cases, reports (STR/CTR drafts, download), webhooks, screening, vault, audit log, custom rules, policy
  bundle (ETag) and event upload; DELETE support; text downloads.
- Local helpers: `audit::verify_chain`, `webhooks::verify`, `jwt` (HS256; optional RS256 verify, ES256, EdDSA),
  `session`, `csrf`, `refresh` (rotation with reuse detection), `replay` (nonces, request signing), `headers`,
  `waf`, `url` (SSRF and open-redirect guards).
- Policy bundle: canonical JSON and HMAC verification, glob and CIDR matching, framework-neutral `Guard` with the
  per-endpoint rule order, bounded event queue, optional `tower` Layer.
- Extras: `Kobo` serde newtype (refuses floats), log redaction (`redact`, optional tracing writer), idempotency cache,
  `Secret<T>`, user-agent classification.
- New optional features, exact-pinned: `jwt-rs256`, `jwt-es256`, `jwt-eddsa`, `tower`, `tracing-redact`.
- `Cargo.toml`: dev profile optimises dependencies so the RSA test key generation is quick.
- New groups `quantum` (quantum algorithms, simulated on our servers) and `physics` (physics of business), the `start.topics` list, and `ask` now also takes a `topic` in place of a question.

## 1.0.0

- Tokens, money, NUBAN, PIN hashing, webhook verification, sealing and the section 3 client.
