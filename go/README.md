# linearjeph Go SDK

Error tracking, request timing, cron heartbeats and dependency reporting for LINEARJEPH maintenance. Standard library only, Go 1.21+.

    go get github.com/kingtechies/linearjeph-sdk/go

```go
linearjeph.Init(linearjeph.Options{Key: "lj_app_YOUR_KEY", Release: "1.4.2"})
defer linearjeph.Flush(5 * time.Second)
http.ListenAndServe(":8080", linearjeph.Recover(mux)) // times requests, captures panics (re-panics after capture)
```

Get the key from Dashboard > Maintenance > your application. The endpoint defaults to `https://linearjeph.cc`.

- `linearjeph.CaptureError(err)`, `Capture(recover())`, `CaptureMessage`, `Heartbeat("nightly-job", "ok", 3600)`.
- Cron: `linearjeph.Monitor("nightly", 86400, func() error { ... })`.
- Dependencies: `ReportPackages()` (build info), `ReportGoSum("go.sum")`, `ReportGoMod("go.mod")`.
- Options: `SampleRate`, `TracesRate`, `BeforeSend`, `ScrubKeys`, `QueueSize`, `Retries`, `Debug`.
- Delivery is asynchronous with a bounded queue and retries with backoff; call `Flush` before exit. Nothing panics into your code.

Full documentation: `docs/sdk/go.md` in the repository, or https://linearjeph.cc/docs/sdk/go. Tests: `go test ./...`. MIT licensed.

## Prophecy (growth intelligence)

### Ask in your own words

Type a question the way you would say it out loud. You do not need to know any business or technical words. The answer comes in everyday language: what it is, what it means, what to do next and how far to rely on it.

```go
p, _ := prophecy.New(prophecy.Options{SecretKey: os.Getenv("LINEARJEPH_SECRET_KEY")}) // server side only
res, err := p.Ask(ctx, "Should I raise my price?")
if err == nil && res.Plain != nil {
	fmt.Println(res.Plain.Means, res.Plain.Next, res.Plain.Trust)
}
```

Any tool: `p.Oracle(ctx, "decide.runway", input, prophecy.OracleOptions{Save: true})`; the list: `p.OracleTools(ctx)`. Helpers are grouped as `start`, `quantum`, `physics`, `decide`, `patterns`, `learn`, `mind`, `seo`, `machines`, `industry`, `sky`, `almanac`, `cards`, `craft`, `faith`, for example `p.Decide().Choice(ctx, input)`. A `time.Time` in a map or list is sent as date and time; use `prophecy.DateOf(t)` for a day. Refusals are `*prophecy.APIError` (`Status`, `Code`, `Message`) and never contain your key or input. The command is `go run github.com/kingtechies/linearjeph-sdk/go/prophecy/cmd/prophecy oracle ...`.

Command line (needs `LINEARJEPH_SECRET_KEY`). It prints the plain explanation; add `--json` for the full result:

    echo '{"question":"Should I raise my price?"}' | prophecy oracle start.ask --input -
    prophecy oracle tools
    prophecy oracle decide.choice --input choice.json --json

Decision log (saved forecasts checked against what happened): `p.Decisions(ctx, status)`, `p.CreateDecision(ctx, fields)`, `p.UpdateDecision(ctx, id, changes)`; traditions go in `prophecy.OracleOptions{Traditions: ...}` and your own key in `IdempotencyKey`. Saved writes carry an `Idempotency-Key` (1 to 200 printable characters without spaces; a random one unless you pass your own) that retries reuse; the same key with different content is refused with 409 `idempotency_conflict`.

`ask` also takes an optional list of traditions it may suggest from (none means business tools only). That choice can reveal religion, so do not store or log it. In place of a question, pass a topic key from `start.topics`: `Ask(ctx, "", prophecy.OracleOptions{Topic: "runway"})`.

Compatibility promise: every result carries a `version`. Within result version 1.x, fields and tools are only added, never renamed or removed. This SDK ignores fields it does not know, and the whole answer stays available in `res.Raw`, so a new field or tool works without an upgrade.

Astrology, tarot and craft tools are traditions for reflection, not evidence. Before sending rows that point to people (learning, pattern and payment tools), replace names, emails and account numbers with a hash (`prophecy.HashUID`) and leave out anything you do not need. A plain hash of a guessable value can be reversed, so add a secret of your own before hashing.

Package `github.com/kingtechies/linearjeph-sdk/go/prophecy` tracks users, payments, features and API requests, scans your codebase locally into a manifest (never source code, env values or secrets), imports history and fetches the projection report. Standard library only.

```go
import "github.com/kingtechies/linearjeph-sdk/go/prophecy"

prophecy.Init(prophecy.Options{IngestKey: os.Getenv("LINEARJEPH_INGEST_KEY"), SecretKey: os.Getenv("LINEARJEPH_SECRET_KEY")})
defer prophecy.Close(5 * time.Second)

prophecy.Signup("user-42", prophecy.SignupOptions{Plan: "free", Channel: "ads", Country: "NG"})
prophecy.Payment("user-42", 49, prophecy.PaymentOptions{Currency: "USD", Plan: "pro"})
prophecy.Feature("export-csv", "user-42")
prophecy.Subscription("user-42", "pro", 49, "active")
prophecy.Churn("user-42", "too expensive")
http.ListenAndServe(":8080", prophecy.Middleware(mux)) // route template, status, duration; use RecordRequest(route, method, status, dur) with chi or gin

m, _ := prophecy.Scan(".")   // manifest; prophecy.SendManifest(m) uploads it
report, _ := prophecy.Report("revenue") // secret key, server side only; also Refresh, Live, EmbedURL(ttl), ImportHistory(kind, rows, progress)
```

User ids are hashed with SHA-256 before they leave the process (`HashUserIDs: prophecy.Bool(false)` to disable). Tracking never panics or returns errors; events are batched (every 2 s or 100), gzipped and retried on 429/5xx with a bounded queue of 10,000.

CLI (keys from `LINEARJEPH_INGEST_KEY`, `LINEARJEPH_SECRET_KEY`, `LINEARJEPH_ENDPOINT`):

    go run github.com/kingtechies/linearjeph-sdk/go/prophecy/cmd/prophecy scan . --send
    go run github.com/kingtechies/linearjeph-sdk/go/prophecy/cmd/prophecy import events history.csv

## Product API client

Package `github.com/kingtechies/linearjeph-sdk/go/products` calls the Fix, Shield, Ops, Models, Agents, Comply and Email APIs with an API key (`ljk_...`, create one in the dashboard). Standard library only. The key and server default to `LJ_API_KEY` and `LJ_BASE_URL` (`https://linearjeph.cc`).

```go
import "github.com/kingtechies/linearjeph-sdk/go/products"

c, err := products.New(products.Options{}) // or Options{APIKey: ..., Org: "12", Timeout: 30 * time.Second}
who, _ := c.Whoami(ctx)

job, _ := c.Fix.CreateJob(ctx, products.JSON{"source_id": "gh:acme/app", "issue": "login crashes on empty email"})
job, err = c.Fix.Wait(ctx, products.Int(job, "id"), 20*time.Minute) // polls until done, pr_open, failed, rejected or cancelled

started, _ := c.Shield.VibeScan(ctx, 4)
scan, _ := c.Shield.WaitVibeScan(ctx, products.Int(started, "id"), 10*time.Minute)
blocking, _ := c.Shield.Gate(scan, "high") // findings at or above high

c.Ops.Incidents(ctx, "open"); c.Models.EndpointUsage(ctx, 3); c.Agents.Action(ctx, 5, "run", nil); c.Comply.Recheck(ctx)
c.Request(ctx, "GET", "/api/v1/market/catalog", nil, nil) // any route not wrapped
```

Every answer is a `products.JSON` (`map[string]any`); lists are under `"results"` (`products.Results`). Non-2xx answers return `*products.ApiError` (`Status`, `Code`, `Message`). GET requests retry 429 and 5xx up to 3 tries; writes are never retried. `Fix.JobPatch` and `Comply.Export` return raw bytes.

A small CLI for CI (the full `lj` ships with the Node and Python SDKs):

    go run github.com/kingtechies/linearjeph-sdk/go/cmd/lj@v1.4.0 shield gate --project 4 --fail-on high
    lj fix run --project 2 --issue "login crashes" --wait
    lj whoami --json

Key from `--key`, then `LJ_API_KEY`, then `~/.config/linearjeph/credentials`. Exit codes: 0 ok, 1 gate or job failed, 2 usage or auth error.

## Email Service

Send transactional email from your own verified domains (paid product, API key scope `email`).

```go
c, _ := products.New(products.Options{}) // LJ_API_KEY, LJ_BASE_URL
dom, _ := c.Email.Domains.Create(ctx, "acme.com") // publish dom["records"] in DNS, or c.Email.Domains.AutoDNS(ctx, id)
c.Email.Domains.Verify(ctx, products.Str(dom, "id"))
att, _ := products.AttachmentFromFile("invoice.pdf")
res, err := c.Email.Send(ctx, products.Message{From: "Acme <hello@acme.com>", To: []string{"you@example.com"}, Subject: "Welcome",
	HTML: "<p>Hi</p>", Attachments: []products.Attachment{att}, IdempotencyKey: "order-42"})
```

    lj email send --from "Acme <hello@acme.com>" --to you@example.com --subject Welcome --text "Hi" --attach invoice.pdf

`lj email send` exits 1 when the message is rejected, 2 on usage, auth or API errors.

## LJ Cards

Read your LJ Cards and pay for orders from them (API key scope `cards`, free, no product needed). The SDK is read only: creating, funding, closing, revealing and sharing cards stays in the dashboard. An order that needs a team approval answers HTTP 202 and the SDK returns a typed `approval pending` result instead of failing.

```go
c, _ := products.New(products.Options{})
cards, _ := c.Cards.List(ctx)                       // {"results": [...]}
card, _ := c.Cards.Get(ctx, "7")
txs, _ := c.Cards.Transactions(ctx, "7", 20, 0)     // id, limit, offset
res, err := c.Cards.Pay(ctx, "/api/v1/<your-order-route>", products.JSON{"sku": "..."}, "7") // pay_with=ljcard, ljcard_id=7
if err == nil && res.Pending != nil {
	fmt.Println("waiting for approval", res.Pending.Approval)
}
```

## LOF (Layers of Fintech)

Fintech security in one module: identifier tokens, masking, integer-kobo money, NUBAN checks and standard crypto in the `lof` package (standard library only, safe to use anywhere), plus a server-side client (API key scope `lof`, active LOF subscription). Raw BVN, NIN, phone, email and account numbers never need to leave your system: send `lofh1_` tokens. Keep the `ljk_` key on your server, never in a browser or mobile app.

```go
import "github.com/kingtechies/linearjeph-sdk/go/lof"

tok, _ := lof.Tokenize("bvn", "222-1234-5678")         // lofh1_634bec07...
masked, _ := lof.Mask("phone", "08031234567")          // +234803****567
kobo, _ := lof.ParseMoney("12.30")                     // int64 1230; never a float
fee, _ := lof.FeeBps(10000, 150)                       // 150, half-up
parts, _ := lof.Allocate(100, []int64{1, 1, 1})        // [34 33 33]
ok := lof.NubanValid("058", "0123456785")              // true

h, _ := lof.HashPIN("482913")                          // scrypt$32768$8$1$salt_b64$hash_b64
lof.VerifyPIN("482913", h)                             // constant time
lof.VerifyWebhook(secret, body, signatureHeader, time.Now().Unix(), 300) // t=<unix>,v1=<hmac-sha256 hex>
sealed, _ := lof.Seal(key32, []byte("secret"), []byte("user-1")) // lofe1.<nonce>.<ct>, AES-256-GCM
```

Go has no argon2id in the standard library and this SDK takes no dependencies, so PIN hashing is scrypt, implemented from RFC 7914 on the standard library and tested against the RFC vectors. Hashes verify in the Ruby SDK too.

```go
c, _ := products.New(products.Options{})               // LJ_API_KEY, LJ_BASE_URL
res, err := c.Lof.Assess(ctx, products.JSON{
	"event": "transfer", "event_id": "evt-123", "user_ref": "u_9",
	"identifiers": []products.JSON{{"kind": "bvn", "token": tok}},
	"amount_kobo": 250000, "kyc_tier": 1, "channel": "app",
})
// res["decision"]: allow | step_up | review | deny
c.Lof.Outcome(ctx, products.Str(res, "assessment_id"), "legit")
c.Lof.Check(ctx, []products.JSON{{"kind": "bvn", "token": tok}}, []string{"102.89.33.7"})
c.Lof.Report(ctx, products.JSON{"kind": "bvn", "token": tok, "category": "mule", "description": "..."})
c.Lof.Posture(ctx, manifest)                            // lof.manifest/1, never source code
c.Lof.LedgerSnapshot(ctx, products.JSON{"as_of": "2026-12-20", "accounts": accounts, "bank_balance_kobo": 100, "tolerance_kobo": 0})
c.Lof.Sweep(ctx, products.JSON{"from_ref": "settlement", "to_ref": "sweep", "amount_kobo": 5000, "at": "...", "reference": "r1"})
c.Lof.PolicyGet(ctx); c.Lof.PolicyPut(ctx, policy); c.Lof.Overview(ctx)
```

Writes carry an `Idempotency-Key` (Assess uses your `event_id`; override with `products.WithIdempotencyKey(ctx, key)`) and retry on 429, 5xx and network errors with backoff, so a repeat is never applied twice.

### LOF v2: tokens, sessions, firewall guard

All standard library. Details and the contract: `docs/lof/CONTRACT-v2.md` (§F, §J, §O, §R).

```go
// JWT: the allowlist is required; "none" is never accepted; the key type must match the algorithm.
claims, err := lof.VerifyJWT(token, []lof.JWTKey{{KID: "2026-12", Public: rsaPub}},
	lof.JWTOptions{Algorithms: []string{"RS256"}, Issuer: "https://id.example.ng", Audience: "api", Leeway: 30 * time.Second})
tok, _ := lof.SignJWT(lof.JWTClaims("https://id.example.ng", "u_1", "api", 15*time.Minute, nil), lof.JWTKey{KID: "k1", Secret: secret32}, lof.HS256)

s, _ := lof.SignSession("u_1", secret32, time.Hour); v, err := lof.VerifySession(s, secret32, oldSecret)
cookie, _ := lof.BuildCookie(lof.CookieOptions{Name: "sid", Value: s, HostPrefix: true, SameSite: http.SameSiteStrictMode})
rt, _ := lof.IssueRefresh(store, "u_1", 30*24*time.Hour); rt2, err := lof.RotateRefresh(store, rt.Token, 30*24*time.Hour) // reuse revokes the family
hdr, _ := lof.SignRequest(secret32, "POST", "/v1/pay", body, time.Now().Unix())

client := lof.SafeOutbound(lof.OutboundOptions{})       // refuses private IPs at connect time (DNS rebinding safe)
dest, ok := lof.SafeRedirect(r.URL.Query().Get("next"), []string{"app.example.ng"})
res := lof.WAF{}.Inspect(r.URL.Path, r.URL.RawQuery, body, r.Header.Get("Content-Type")) // report first, then block
```

Webhooks and the audit chain:

```go
body, ok := products.ReadLofWebhook(r, whsecSecret, 0)  // checks the LOF-Signature header (t=...,v1=...)
res := c.Lof.VerifyChain(events)                         // local recompute; {OK, HeadSeq, HeadHash, FirstBadSeq}
```

The guard (`github.com/kingtechies/linearjeph-sdk/go/lof/guard`) evaluates the signed policy bundle locally and calls LOF only for classify, pass verification and assess. It fails open (a warning is logged at most once a minute) unless `FailClosed` is set.

```go
g, err := guard.New(guard.Config{
	Lof: c.Lof, BundleKey: os.Getenv("LOF_BUNDLE_KEY"),     // lofbk_..., from c.Lof.BundleKeyCreate; keep it in your secret manager
	TrustedProxies: []string{"10.0.0.0/8"},                 // X-Forwarded-For is only read from these
	WAFMode: "report",                                      // switch to "block" once you have seen your traffic
	CSRF: &guard.CSRFConfig{Secrets: [][]byte{csrfSecret}, SessionID: sessionID},
	Tarpit: 3 * time.Second,
})
defer g.Close(ctx)                                          // flushes the batched events
http.ListenAndServe(":8080", g.Middleware(mux))
srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10}
```

Slow requests: set `ReadHeaderTimeout` and `MaxHeaderBytes` on your `http.Server` (the guard cannot act before the headers arrive); the guard adds a body read deadline (`BodyTimeout`, default 10 s) and a body cap (`MaxBody`, default 1 MiB, per route `max_body_kb`). The challenge pass is read from the `LOF-Challenge-Token` header (`LOF-Pass` is a deprecated alias) or the `lof_pass` cookie. Decisions: `challenge` is 401 with `LOF-Challenge: required`, `block` 403, `rate_limited` 429 with `Retry-After`, and every response carries `LOF-Request-Id`. Volumetric floods are absorbed at the edge, not by the SDK.

Adapters (nothing is imported by the SDK):

```go
r.Use(g.Middleware)                                          // chi, gorilla/mux, net/http
r.Use(func(c *gin.Context) {                                 // gin
	if !g.Serve(c.Writer, c.Request, func(w http.ResponseWriter, req *http.Request) { c.Request = req; c.Next() }) { c.Abort() }
})
e.Use(echo.WrapMiddleware(g.Middleware))                     // echo
```

Extras: `guard.Idempotency(guard.IdempotencyConfig{})` (replay, 409 in flight, 422 key reuse), `lof.VerifyPINOrDummy` / `lof.CheckPINStrength` / `lof.PINLockout`, `slog.New(lof.NewRedactHandler(h))`, `lof.Kobo` and `lof.NullKobo` for `database/sql` (a float column is an error, never rounded), and `guard.AssessInterceptor` for gRPC unary calls (types mirror `grpc.UnaryServerInterceptor`; the adapter is four lines, see the package doc).
