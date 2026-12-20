# Changelog

## Unreleased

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

## 1.0.0

- Tokens, money, NUBAN, PIN hashing, webhook verification, sealing and the section 3 client.
