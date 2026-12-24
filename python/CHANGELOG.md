# Changelog

## 1.7.0

Prophecy Oracle. Call `lj.prophecy.oracle(tool, {...})` from a server. The catalogue holds 134 tools for forecasting, decisions, patterns in your own data, customer psychology, search, industry playbooks, machines and robots, and the traditions a business chooses to use.

- `ask` takes a plain question and answers in everyday words; `start`, `quantum`, `physics`, `decide`, `patterns`, `learn`, `mind`, `seo`, `industry`, `machines`, `sky`, `cards`, `faith` and `craft` call one tool each.
- Any tool key in the live catalogue works, including keys added after this release.
- Results can be saved and read later. An idempotency key makes a retried save count once.
- `start.seer`: today's page from the Seer, which learns from the project's own sales every night: expected sales with a range, warnings, what to do this week, and how often it was right.
- A decision log: record a decision and what you expect, then its result, and see how good your forecasts are.
- Clear errors name the field to correct. Requests over the limit wait for the time the server asks for.

## 1.6.0

LOF v2. Still no required dependencies (`cryptography` stays optional, only for RS256, ES256, EdDSA and AES sealing).

- Client (`lj.lof`): `cases` (list, get, assign, note, resolve), `reports` (callable, still lists consortium reports, plus `str`, `ctr`, `list`, `download`), `webhooks` (list, create, delete, test, deliveries, and `verify` for the `LOF-Signature` header), `screen(name, kind, dob, country, threshold)` and `screen_lists`, `vault` (tokenize, detokenize, delete, stats, rotate; card numbers are refused locally), `audit` (append, list, verify, export, and the local `verify_chain`), `rules` (list, create, update, delete, test), plus `bot`, `wall` and `ai`. A float in any `*_kobo` field is refused before the request is sent.
- Hardening helpers: `lof.jwt` (HS256 stdlib; RS256, ES256, EdDSA with `cryptography`; required algorithm allowlist, never `none`, algorithm and key-type match, `crit` and oversized tokens rejected, `kid` rotation and JWKS, leeway capped at 60 s), `lof.session` (signed expiring values, secret rotation, cookie options with `__Host-`), `lof.refresh` (rotation with reuse detection that revokes the family, pluggable store), `lof.csrf`, `lof.nonce`, `lof.reqsign` (`sign_request`, `verify_request`), `lof.headers.secure` (nonce CSP, HSTS and the rest), `lof.waf` (SQLi, XSS, traversal and command injection scoring, report-only by default), `lof.url.safe_outbound` and `safe_redirect`.
- Signed policy bundle: `lof.bundle` (canonical JSON signature check, ETag cache, rollback and forgery refused, fail open or closed) and `lof.policy` (local evaluator: bans, deny lists, geo and ASN, Tor and datacenter, AI agent and bot policy, rate, hours, body size, WAF, challenge, assess).
- Framework guards in `lof.guards`, no hard dependencies: generic WSGI and ASGI middleware, Django middleware and `lof_protect` decorator, Flask extension, FastAPI dependency. Events are reported in batches through a bounded background queue. Fail open by default, 800 ms network timeout, tarpit, `LOF-Request-Id` on every response.
- Vector alignment (docs/lof/vectors-v2*.json): `lof.firewall.evaluate` is a port of the server evaluator (server rule and reason codes, `allow` list, `{"routes": [...]}` ban scope, lockdown, vpatch, money, report mode, ja3/ja4); `/api/**` now matches `/api`, paths are case-insensitive and decoded; CSRF tokens are `<nonce>.<mac>` (`lofcsrf1`), request signing uses `lofreq1`, sessions carry `iat`; `JwtError.wire_code`. The `tarpit` bot policy remains a local extension.
- Extras: `lof.idempotency` (Idempotency-Key middleware for money routes), `lof.logfilter` (PII redaction for `logging`), `lof.validators` (refuse float money in Django, SQLAlchemy and plain code), `lof.tasks.guarded_payout` (assess before a payout job runs; Celery or any callable), `lof.receiver` (webhook verification with secret rotation and duplicate-delivery protection).

## 1.5.0

Adds LOF (Layers of Fintech): `from linearjeph import lof` with `tokenize`/`normalize`/`mask` (`lofh1_` identifier tokens), `lof.money` (integer kobo: `parse` rejects floats with TypeError, `format`, `allocate`, `fee_bps`, checked `add`/`sub`), `lof.nuban`, and `lof.crypto` (`hash_pin`/`verify_pin` with argon2id when `argon2-cffi` is installed, else scrypt; `verify_webhook`; AES-256-GCM `seal`/`open` which need the optional `cryptography` package and raise an ImportError hint without it; base64 is standard with padding). The product client gains `lj.lof` (`assess`, `outcome`, `check`, `report`, `posture`, `ledger_snapshot`, `sweep`, `policy_get`/`policy_put`, `overview`) with an `Idempotency-Key` on every write and retries on 429 and 5xx. New CLI: `lj lof scan [dir] [--send] [--json]` (local scanner that builds `lof.manifest/1` and never sends source code), `lj lof kobo-plan [dir] --dialect postgres|mysql`, `lj lof overview`, `lj lof posture`; also `python -m linearjeph.lof`. No new required dependencies.

Adds LJ Cards to the product client (API key scope `cards`, read only): `lj.cards.list()`, `lj.cards.get(id)`, `lj.cards.transactions(id, limit, offset)`, and `lj.cards.pay(path, body, card_id=)` which adds `pay_with=ljcard` and `ljcard_id` to an order you post and returns an `ApprovalPending` (`.approval`) when the server answers HTTP 202 `approval_pending`. New CLI: `lj card list`, `lj card show <id>`, `lj card transactions <id> [--limit] [--offset]`, all with `--json`. Cards cannot be created, funded, closed or revealed through the SDK. No new dependencies.

## 1.4.0

Adds the Email Service to the product client: `lj.email.send(...)` (from, to, cc, bcc, reply_to, subject, html, text, headers, tags, attachments from file paths or bytes, `idempotency_key` sent as the `Idempotency-Key` header), `lj.email.domains.list/create/get/verify/auto_dns/delete`, `lj.email.messages.list/get`, `lj.email.usage()` and an `attachment()` helper. New CLI: `lj email send`, `lj email domains [add|verify|dns|rm]`, `lj email messages`, `lj email usage`; `lj email send` exits 1 when the message is rejected (unverified domain, plan limit, rate limit, suspended). Needs an API key with the `email` scope. No new dependencies.

## 1.3.0

Adds the product SDK client and the `lj` command line. `from linearjeph import Client` gives `fix`, `shield`, `ops`, `models`, `agents` and `comply` namespaces over the customer API with an `ljk_` API key (`LJ_API_KEY`, `LJ_BASE_URL`), typed `ApiError`, retries for GET on 429 and 5xx, `client.request()` for anything unwrapped, and helpers `fix.wait`, `shield.wait_scan`, `shield.gate`, `agents.wait_run`. New console scripts `lj` and `linearjeph-cli` (login, logout, whoami, fix, shield, ops, models, agents, comply, api) with `--json` and CI exit codes (0 ok, 1 gate or job failed, 2 usage or auth error). Credentials are stored in `~/.config/linearjeph/credentials` with mode 0600. No new dependencies.

## 1.2.0

Adds Prophecy, the paid growth-intelligence module: `linearjeph.prophecy` (`init`, `track`, `feature`, `signup`, `payment`, `subscription`, `churn`, `identify`), WSGI, ASGI, Django and Flask request middleware, a local codebase scanner (`scan`, `send_manifest`), history import, report access and signed embed URLs. New CLI: `python -m linearjeph.prophecy scan [dir] [--send]` and `python -m linearjeph.prophecy import <events|customers> <file>`. See docs/sdk/prophecy.md.

## 1.1.0

Adds metrics, structured logs, tracing, cron check-ins, release and deploy markers and health checks. `monitor` now sends start, ok and fail check-ins with the run duration. Full notes: docs/sdk/CHANGELOG.md. New groups `quantum` (quantum algorithms, simulated on our servers) and `physics` (physics of business), the `start.topics` list, and `ask` now also takes a `topic` in place of a question.

## 1.0.0

Error tracking, performance transactions, heartbeats and dependency reporting.
