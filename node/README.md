# @linearjeph/sdk: revenue forecasting, growth analytics and monitoring for Node.js

The official Node.js SDK for [LINEARJEPH](https://linearjeph.cc). No runtime dependencies, Node 18+, CommonJS + ESM +
TypeScript types.

- **Prophecy** (growth intelligence): track signups, payments, subscriptions and feature use, scan your codebase locally,
  import your history, and get a 12-month **MRR/ARR forecast with P10-P90 ranges**, churn and cohort retention, LTV,
  feature impact (which features earn and which are dead weight), API health, security checks, an indicative valuation
  and a ranked 90-day plan. Statistics and simulation, not guesswork. [See a sample report](https://linearjeph.cc/prophecy).
- **Maintenance**: error tracking, performance timing, logs, tracing, cron heartbeats and dependency reporting.
- Express/Connect middleware and Next.js route handler helpers.

```
npm install @linearjeph/sdk
```

## Prophecy quick start

```js
const { prophecy } = require("@linearjeph/sdk");

prophecy.init({ ingestKey: "lj_app_YOUR_KEY", secretKey: process.env.LINEARJEPH_SECRET_KEY }); // secret: server only
app.use(prophecy.middleware());                       // API routes, status and timing (no bodies)
prophecy.signup(user.id, { plan: "free", channel: "google" });
prophecy.feature("export-pdf", user.id);
prophecy.payment(user.id, 49, "USD", { plan: "pro" });

const { report } = await prophecy.report();           // the latest projection
console.log(report.headline.verdict);
```

Scan the codebase (sends a manifest of routes, dependencies and infrastructure, never your source code):
`npx linearjeph prophecy scan . --send`. Full guide: https://linearjeph.cc/docs/sdk/prophecy

## Monitoring quick start

```js
const linearjeph = require("@linearjeph/sdk");
linearjeph.init({ key: "lj_app_YOUR_KEY", release: "1.4.2", environment: "production" });
linearjeph.captureException(new Error("boom"));   // uncaught exceptions are captured automatically
```

Get the key from Dashboard > Maintenance > your application. The endpoint defaults to `https://linearjeph.cc`.

- Express: `app.use(linearjeph.requestHandler())` first, `app.use(linearjeph.errorHandler())` after the routes.
- `captureMessage`, `heartbeat("nightly-job", "ok", 3600)`, `reportPackages()` (reads `package-lock.json`).
- Cron: `await linearjeph.monitor("nightly", job, { intervalS: 86400, flush: true })`.
- Performance: `await linearjeph.withTransaction("checkout", fn)` or `startTransaction(name).end()`.
- Options: `sampleRate`, `tracesSampleRate`, `beforeSend`, `scrubKeys`, `maxQueue`, `retries`, `debug`.
- Sending is asynchronous with a bounded queue, retries with backoff, and a flush on `beforeExit`. The SDK never throws into your code.

Full documentation: `docs/sdk/node.md` in the repository, or https://linearjeph.cc/docs/sdk/node. Tests: `npm test`. MIT licensed.

## Prophecy (growth intelligence, $500/month)

Tracks users, payments, feature use and API traffic, scans your codebase locally and returns a forecast report. Full guide: https://linearjeph.cc/docs/sdk/prophecy

```js
const { prophecy } = require("@linearjeph/sdk");   // or: import { prophecy } from "@linearjeph/sdk"
prophecy.init({ ingestKey: process.env.LINEARJEPH_INGEST_KEY, secretKey: process.env.LINEARJEPH_SECRET_KEY });
app.use(prophecy.middleware());                      // route template, method, status, duration only
prophecy.signup(user.id, { plan: "free", channel: "ads" });
prophecy.payment(user.id, 29, "USD", { plan: "pro" });
prophecy.feature("export-csv", user.id);
await prophecy.sendManifest(prophecy.scan("."));     // or: npx @linearjeph/sdk prophecy scan --send
const { report } = await prophecy.report();          // secret key, server side only
```

CLI: `npx @linearjeph/sdk prophecy scan [dir] [--send]`, `npx @linearjeph/sdk prophecy import events history.csv`. User ids are SHA-256 hashed by default.

## Product SDKs and the lj command

The same package ships an API client and a command line for the LINEARJEPH products Fix, Shield, Ops, Models, Agents and Comply. Create an API key in the dashboard (API keys); it only works for products your organization has.

```js
const { Client } = require("@linearjeph/sdk");        // or: import { Client } from "@linearjeph/sdk/products"
const lj = new Client({ apiKey: process.env.LJ_API_KEY });   // baseUrl defaults to https://linearjeph.cc (LJ_BASE_URL)

const job = await lj.fix.run(12, { issue: "Checkout returns 500 when the cart is empty" });
const done = await lj.fix.wait(job.id, { timeout: 900 });     // done | accepted | failed | rejected | cancelled | pr_open

const queued = await lj.shield.vibe.scan(12);
const scan = await lj.shield.vibe.wait(queued.id);
const bad = lj.shield.gate(scan, "high");                      // findings at or above "high"

await lj.request("GET", "opsagent/summary");                   // any route not wrapped
```

Namespaces: `fix`, `shield`, `ops`, `models`, `agents`, `comply`, plus `whoami()` and `request(method, path, body, query)`. Errors are `ApiError` with `status`, `code` and `message`. GET requests retry on 429 and 5xx (3 tries, honouring `Retry-After`). The method to route table is `ROUTES` in `products.cjs`.

```
lj login                              # saves the key to ~/.config/linearjeph/credentials (mode 0600, XDG_CONFIG_HOME respected)
lj whoami
lj fix run --project 12 --issue "Checkout returns 500" --wait
lj shield gate --project 12 --fail-on high
lj ops status | lj ops incidents | lj ops backup 3 --wait | lj ops drill 3 --wait
lj models list | lj agents run 7 --wait | lj comply export --out audit.zip
lj api GET fixops/jobs
```

`lj --help` and `lj <product> --help` list every command. Add `--json` for raw JSON. The key comes from `--key`, then `LJ_API_KEY`, then the saved credentials, and is never printed. Exit codes: 0 ok, 1 gate or job or scan failed (or an email send was rejected), 2 usage, auth, API or network error. `linearjeph <product> ...` is the same command.

CI (GitHub Actions), failing the build on high or critical findings:

```yaml
jobs:
  shield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v4
        with: { node-version: 20 }
      - run: npx -y @linearjeph/sdk@1.5.0 shield gate --project 12 --fail-on high
        env:
          LJ_API_KEY: ${{ secrets.LJ_API_KEY }}
```

With `npx` the command is `linearjeph shield gate ...` (the package's first binary); after `npm i -g @linearjeph/sdk` use `lj`.

## Email Service

Send transactional email from your own verified domains (paid product, API key scope `email`).

```js
const { Client } = require("@linearjeph/sdk/products");
const lj = new Client();                                   // LJ_API_KEY, LJ_BASE_URL
const dom = await lj.email.domains.create("acme.com");     // publish dom.records in DNS, or lj.email.domains.autoDns(dom.id)
await lj.email.domains.verify(dom.id);
await lj.email.send({ from: "Acme <hello@acme.com>", to: "you@example.com", subject: "Welcome", html: "<p>Hi</p>",
  attachments: ["invoice.pdf"], idempotencyKey: "order-42" });
console.log((await lj.email.usage()).emails);
```

```
lj email send --from "Acme <hello@acme.com>" --to you@example.com --subject Welcome --text "Hi" --attach invoice.pdf
lj email domains add acme.com | lj email domains verify 3 | lj email messages | lj email usage
```

`lj email send` exits 1 when the message is rejected, 2 on usage, auth or API errors.

## LJ Cards

Read your LJ Cards and pay for orders from them (API key scope `cards`, free, no product needed). The SDK is read only: creating, funding, closing, revealing and sharing cards stays in the dashboard. An order that needs a team approval answers HTTP 202 and the SDK returns a typed `approval pending` result instead of failing.

```js
const { Client, ApprovalPending } = require("@linearjeph/sdk/products");
const lj = new Client();
for (const card of (await lj.cards.list()).results) console.log(card.number_masked, card.balance, card.currency);
await lj.cards.get(7);
await lj.cards.transactions(7, 20, 0);                                    // id, limit, offset
const res = await lj.cards.pay("market/<your-order-route>", { sku: "..." }, 7);   // pay_with=ljcard, ljcard_id=7
if (res instanceof ApprovalPending) console.log("waiting for approval", res.approval);
```

```
lj card list | lj card show 7 | lj card transactions 7 --limit 20     # add --json for raw JSON
```

## LOF (Layers of Fintech)

Fraud, identity and security building blocks for Nigerian fintech, plus a posture scanner for your code (paid product, API key scope `lof`). Import it as `@linearjeph/sdk/lof`. Money is integer kobo (BigInt) and raw BVN, NIN, phone, email and account numbers never leave your system: the client sends `lofh1_` tokens.

```js
const lof = require("@linearjeph/sdk/lof");
lof.tokenize("bvn", "222-1234-5678");              // lofh1_... (SHA-256 token, same in every LOF SDK)
lof.mask("phone", "08031234567");                  // +234803****567
lof.money.parse("12.30");                          // 1230n; floats are refused, a number is kobo and must be a safe integer
lof.money.feeBps(10000n, 150n);                    // 150n (half up);  lof.money.allocate(100n, [1, 1, 1]) -> [34n, 33n, 33n]
lof.nuban.valid("058", "0123456785");              // true
const stored = await lof.crypto.hashPin("1234");   // scrypt$32768$8$1$salt$hash
await lof.crypto.verifyPin("1234", stored);        // true (constant time)
lof.crypto.verifyWebhook(secret, rawBody, signatureHeader);   // t=<unix>,v1=<hmac>, 300 s tolerance
const sealed = lof.crypto.seal(key32, "secret", "aad");   // lofe1.<nonce>.<ciphertext>, AES-256-GCM

const { Client } = require("@linearjeph/sdk/products");   // server side only: it refuses to run in a browser
const c = new Client();                                    // LJ_API_KEY, LJ_BASE_URL
const a = await c.lof.assess({ event: "transfer", event_id: "tx-42", user_ref: "u1", amount_kobo: 250000n, ip: "102.89.33.7",
  identifiers: [{ kind: "bvn", value: "22212345678" }] });   // values are tokenised locally; a.decision is allow|step_up|review|deny
await c.lof.outcome(a.assessment_id, "fraud");             // feeds calibration
await c.lof.check({ identifiers: [{ kind: "phone", value: "08031234567" }], ips: ["102.89.33.7"] });   // consortium lookup
```

Writes carry an `Idempotency-Key` (the `event_id` for `assess`) and retry on 429 and 5xx. Other methods: `report`, `posture`, `latestPosture`, `ledgerSnapshot`, `sweep`, `policyGet`, `policyPut`, `overview`, `status`.

### LOF v2 (1.6.0): server-side clients, token helpers and framework guards

Everything below is server side and has zero dependencies. The v2 client namespaces hang off `c.lof` (same key, same browser refusal, writes carry an `Idempotency-Key`):

```js
await c.lof.cases.list({ status: "open" });  await c.lof.cases.resolve(id, { resolution: "confirmed_fraud", report_to_consortium: true, category: "mule" });
await c.lof.reports.str({ case_ids: [id], narrative: "..." });        // draft only; you file it through your own account
const r = await c.lof.reports.download(rid, "xml");                    // c.lof.reports() is still the v1 call
const hook = await c.lof.webhooks.create({ url: "https://you.example.ng/lof", events: ["case.opened"] });   // hook.secret is shown once
c.lof.webhooks.verify(hook.secret, rawBody, req.headers["lof-signature"]);
await c.lof.screen("Alhaji Musa Bello", "person", "1970-01-01", "NG");    // sanctions screening; c.lof.screenLists.* for your own lists
const t = await c.lof.vault.tokenize("bvn", "22212345678");            // card numbers are refused
const log = await c.lof.audit.export();  c.lof.audit.verifyChain(log, { anchor: headHashFromYourEmail });   // local, no network
await c.lof.bot.classify({ ip, user_agent, headers });  await c.lof.net.lookup([ip]);  await c.lof.ai.inspect({ direction: "input", text });
await c.lof.wall.bans.create({ kind: "asn", value: "AS64500", action: "block" });  const bundle = await c.lof.wall.bundle(process.env.LOF_BUNDLE_KEY);
```

Token, session and HTTP helpers (`@linearjeph/sdk/lof`):

```js
const { jwt, session, cookie, refresh, csrf, nonce, signRequest, headers, waf, url } = require("@linearjeph/sdk/lof");
jwt.verify(token, keys, { algorithms: ["RS256"], issuer, audience, maxAge: 3600, leeway: 30 });   // allowlist required; none, alg/key confusion, crit, oversize, unknown kid all throw
jwt.sign({ sub: "u1" }, privateKey, { expiresIn: 900, kid: "2026-12" });                          // HS256 / RS256 / ES256 / EdDSA
const s = session.sign("sess_1", secret, 3600);  session.verify(s, [newSecret, oldSecret]);      // rotation: first signs, any verifies
res.setHeader("Set-Cookie", cookie.build("sid", s, { hostPrefix: true, maxAge: 3600 }));          // __Host-sid; Secure, HttpOnly, SameSite=Lax
const first = await refresh.issue("device-1", store);  const next = await refresh.rotate(first.token, store);   // reusing `first` revokes the family
csrf.issue(sessionId, secret);  csrf.check(cookieToken, headerToken, sessionId, secret);
await nonce.check(store, requestNonce, 300);                      // false on replay
signRequest.sign({ method, path, body, secret });                 // t=..,v1=.. ; await signRequest.verify({ ..., header, secret, replay: store })
const { headers: h, nonce: cspNonce } = headers.secure();         // CSP with a per-response nonce, HSTS and the rest
const safe = await url.safeOutbound(userSuppliedUrl);              // DNS resolved, private/loopback/metadata refused; connect to safe.address
url.safeRedirect(req.query.next, ["app.example.ng"], "/home");     // open-redirect guard
```

Framework guards. One core: signed policy bundle (ETag, 60 s cache, HMAC verified, rollback refused), bans, per-route rules, bot classify and challenge-pass verification, assess on money routes, WAF (report-only unless you choose `block`), CSRF, per-IP rate limit, body limit, slow-request cut-off, tarpit and batched events to `net/events`. Default is fail-open with a warning (800 ms timeout); `failClosed: true` answers 503. Denials carry `LOF-Request-Id`; `challenge` is 401 with `LOF-Challenge: required`, rate limiting is 429 with `Retry-After`.

```js
const guard = lof.guard.create({ client: c, bundleKey: process.env.LOF_BUNDLE_KEY, trustProxy: 1,
  bot: { routes: ["/login", "/api/transfers/**"] }, assess: { routes: [{ pattern: "/api/transfers/*", methods: ["POST"], event: "transfer" }] },
  csrf: { secret, getSessionId: (r) => r.headers["x-session"] }, getAccount: (r) => r.headers["x-user"] });
app.use(guard.express());                                // Express / Connect
await fastify.register(guard.fastify());                 // Fastify
@UseGuards(new (guard.NestGuard)())                      // NestJS, no Nest dependency
export const POST = guard.next(async (req) => Response.json({ ok: true }));   // Next.js (App Router or Pages API)
lof.guard.hardenServer(server);                          // header, request and keep-alive timeouts
```

`trustProxy` is `false` by default (the socket address is the client). A number is how many proxy hops to trust, an array of CIDRs trusts those proxies; never trust `X-Forwarded-For` blindly, an attacker can prepend entries. The WAF is a tripwire for obvious attack strings, not a substitute for parameterised queries and output encoding.

Extras (`lof.extras`): `idempotency()` for money routes (same key and request replays the stored response, a different request is 422, a concurrent one is 409), `costBudget()` per-route request cost budgets, `securityTxt()` (RFC 9116, with middleware), `signWebhook()` / `sendWebhook()` for your own outbound webhooks through the SSRF guard, and `redact()` / `redactingFormatter()` to keep BVN, NIN, phones, emails, cards and keys out of your logs. Shared test vectors for all of the above are in `docs/lof/vectors-v2.json`.

```
lj lof scan [dir] [--send] [--json] [--declare answers.json] [--no-audit]
lj lof kobo-plan [dir] --dialect postgres|mysql
lj lof posture | lj lof overview | lj lof status
```

`lj lof scan` reads your project locally (JS and TS, Python, Go, PHP, Ruby, Java and Kotlin, SQL migrations, Prisma) and builds a manifest of findings: float money columns, password and PIN hashing, weak hashes, secret counts (never values), cookie flags, CORS, rate limiting, idempotency keys, ledger tables, MFA, webhook signature checks, audit log, HSTS and CSP, debug flags, SQL string building and `npm audit` counts from `package-lock.json` (use `--no-audit` to skip). It never sends source code. Nothing is sent unless you pass `--send`, which posts the manifest with your key and prints your posture score. `declared` (DPO, DPIA and similar answers) stays empty unless you pass `--declare answers.json`. `lj lof kobo-plan` prints the expand, backfill, verify, switch and contract SQL for every float money column so you can move to integer kobo without downtime.
