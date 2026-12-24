# Changelog

## 1.7.0

Prophecy Oracle. Call `prophecy.oracle(tool, input)` from a server, with types. The catalogue holds 134 tools for forecasting, decisions, patterns in your own data, customer psychology, search, industry playbooks, machines and robots, and the traditions a business chooses to use.

- `ask` takes a plain question and answers in everyday words; `start`, `quantum`, `physics`, `decide`, `patterns`, `learn`, `mind`, `seo`, `industry`, `machines`, `sky`, `cards`, `faith` and `craft` call one tool each.
- Any tool key in the live catalogue works, including keys added after this release.
- Results can be saved and read later. An idempotency key makes a retried save count once.
- `start.seer`: today's page from the Seer, which learns from the project's own sales every night: expected sales with a range, warnings, what to do this week, and how often it was right.
- A decision log: record a decision and what you expect, then its result, and see how good your forecasts are.
- Clear errors name the field to correct. Requests over the limit wait for the time the server asks for.

## 1.6.0

LOF v2, server side. New `client.lof` namespaces: `cases`, `reports` (`str`, `ctr`, `list`, `download`; calling `reports()` is still the v1 consortium call), `webhooks` (with a synchronous `verify`), `screen` and `screenLists`, `vault` (card numbers refused), `audit` (with a local `verifyChain`), `rules`, `bot` (`classify`, `verify`, `sitekeys`), `net` (`lookup`, `observe`, `graph`, `indicators`), `wall` (`routes`, `bans`, `blocks`, `bundle`, `createBundleKey`, `events`) and `ai` (`inspect`, `toolGuard`). New helpers on `@linearjeph/sdk/lof`: `jwt` (HS256, RS256, ES256, EdDSA with a mandatory algorithm allowlist, `kid` rotation, and refusal of `none`, alg/key confusion, `crit` and oversized tokens), `session`, `cookie` (`__Host-`), `refresh` (rotation with reuse detection and a pluggable store), `csrf`, `nonce`, `signRequest`, `headers.secure` (nonce CSP), `waf`, and `url.safeOutbound`, `safeFetch` and `safeRedirect`. Policy bundle client and local evaluator (`bundle`: HMAC over canonical JSON, ETag, 60 s cache, rollback refusal, section O order, ban list with allow-list precedence), and framework guards `guard.create()` -> `express()`, `fastify()`, `NestGuard`, `next()` plus `guard.hardenServer()`. Extras: `extras.idempotency`, `costBudget`, `securityTxt`, `signWebhook` / `sendWebhook`, `redact` / `redactingFormatter`. Zero dependencies. The `lof/` folder ships with the package.

## 1.5.0

Adds LOF (Layers of Fintech) for Nigerian fintech, importable as `@linearjeph/sdk/lof` (API key scope `lof`). Local helpers with no network: `tokenize`, `normalize` and `mask` for BVN, NIN, phone, email, account, device and IP (`lofh1_` tokens, so raw identifiers never leave your system); `money` in integer kobo (`parse`, `format`, `allocate`, `feeBps`, checked `add` and `sub`, BigInt, floats refused); `nuban.valid` and `nuban.checkDigit`; `crypto.hashPin` and `verifyPin` (scrypt, constant time), `verifyWebhook`, and AES-256-GCM `seal` and `open`. Server-side client `client.lof`: `assess`, `outcome`, `check`, `report`, `posture`, `ledgerSnapshot`, `sweep`, `policyGet`, `policyPut`, `overview`; it refuses to run in a browser, sends an `Idempotency-Key` on every write and retries 429 and 5xx. New CLI: `lj lof scan [dir] [--send] [--json] [--declare file.json]` builds the `lof.manifest/1` posture manifest from your code (counts, file names and line numbers only, never source) and `lj lof kobo-plan [dir] --dialect postgres|mysql` prints the expand, backfill, verify and contract migration for each float money column. The package version is now 1.5.0 together with LJ Cards below.

Adds LJ Cards to the product client (API key scope `cards`, read only): `client.cards.list()`, `get(id)`, `transactions(id, limit, offset)`, and `cards.pay(path, body, cardId)` which adds `pay_with: "ljcard"` and `ljcard_id` to an order you post and resolves to an `ApprovalPending` (`.approval`) when the server answers HTTP 202 `approval_pending` (`approvalPending()` helper, with types). New CLI: `lj card list`, `lj card show <id>`, `lj card transactions <id> [--limit] [--offset]`, all with `--json`. Cards cannot be created, funded, closed or revealed through the SDK.

## 1.4.0

Adds the Email Service to the product client: `client.email.send({ from, to, cc, bcc, replyTo, subject, html, text, headers, tags, attachments, idempotencyKey })` (attachments from file paths or bytes are base64 encoded; the key is sent as the `Idempotency-Key` header), `email.domains.list/create/get/verify/autoDns/delete`, `email.messages.list/get`, `email.usage()` and an `attachment()` helper, with types. New CLI: `lj email send`, `lj email domains [add|verify|dns|rm]`, `lj email messages`, `lj email usage`; `lj email send` exits 1 when the message is rejected (unverified domain, plan limit, rate limit, suspended). Needs an API key with the `email` scope.

## 1.3.0

Adds the product API client and the `lj` command line for the Fix, Shield, Ops, Models, Agents and Comply products. `new Client({ apiKey })` (also `@linearjeph/sdk/products`) wraps the customer API with namespaces `fix`, `shield`, `ops`, `models`, `agents`, `comply`, `whoami()`, a generic `request()`, typed `ApiError`, GET retries on 429/5xx, and helpers `fix.wait`, `shield.gate`, `shield.gateProject`, `agents.waitRun`. New binaries: `lj` (and `linearjeph <product> ...`) with `login`, `logout`, `whoami`, `--json` output, and exit codes 0 ok, 1 gate or job failed, 2 usage, auth or API error. The existing `linearjeph prophecy scan|import` commands are unchanged.

## 1.2.0

Adds Prophecy, the paid growth-intelligence module: `prophecy.init/track/feature/signup/payment/subscription/churn/identify`, Express and Next.js request middleware, a local codebase scanner (`scan`, `sendManifest`), history import, report access and signed embed URLs. Also importable as `@linearjeph/sdk/prophecy`. New CLI: `linearjeph prophecy scan [dir] [--send]` and `linearjeph prophecy import <events|customers> <file>`. See docs/sdk/prophecy.md.

## 1.1.0

Adds metrics, structured logs, tracing, cron check-ins, release and deploy markers and health checks. `monitor` now sends start, ok and fail check-ins with the run duration. Full notes: docs/sdk/CHANGELOG.md. New groups `quantum` (quantum algorithms, simulated on our servers) and `physics` (physics of business), the `start.topics` list, and `ask` now also takes a `topic` in place of a question.

## 1.0.0

Error tracking, performance transactions, heartbeats and dependency reporting.
