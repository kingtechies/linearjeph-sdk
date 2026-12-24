

## Prophecy: ask in your own words

Type a question the way you would say it out loud. You do not need to know any business or technical words. The answer comes in everyday language: what it is, what it means, what to do next and how far to rely on it.

```ruby
require "linearjeph"
p = Linearjeph::Prophecy::Client.new(secret_key: ENV["LINEARJEPH_SECRET_KEY"]) # server side only
res = p.ask("Should I raise my price?")
puts res.plain&.means, res.plain&.next, res.plain&.trust
```

Any tool: `p.oracle("decide.runway", input, save: true)`; the list: `p.oracle_tools`. Helpers are grouped as `start`, `quantum`, `physics`, `decide`, `patterns`, `learn`, `mind`, `seo`, `machines`, `industry`, `sky`, `almanac`, `cards`, `craft`, `faith`, for example `p.decide.choice({ options: [] })` (keep the braces). `Date`, `Time` and `DateTime` values are converted for you. Refusals raise `Linearjeph::Prophecy::Error` (`status`, `code`) and never contain your key or input.

Command line (needs `LINEARJEPH_SECRET_KEY`). It prints the plain explanation; add `--json` for the full result:

    echo '{"question":"Should I raise my price?"}' | prophecy oracle start.ask --input -
    prophecy oracle tools
    prophecy oracle decide.choice --input choice.json --json

Decision log (saved forecasts checked against what happened): `p.decisions(status)`, `p.create_decision(fields, idempotency_key: nil)`, `p.update_decision(id, changes)`; `p.ask(question, traditions)`. Saved writes carry an `Idempotency-Key` (1 to 200 printable characters without spaces; a random one unless you pass your own) that retries reuse; the same key with different content is refused with 409 `idempotency_conflict`.

`ask` also takes an optional list of traditions it may suggest from (none means business tools only). That choice can reveal religion, so do not store or log it. In place of a question, pass a topic key from `start.topics`: `ask(topic: "runway")`.

Compatibility promise: every result carries a `version`. Within result version 1.x, fields and tools are only added, never renamed or removed. This SDK ignores fields it does not know, and the whole answer stays available in `res.raw`, so a new field or tool works without an upgrade.

Astrology, tarot and craft tools are traditions for reflection, not evidence. Before sending rows that point to people (learning, pattern and payment tools), replace names, emails and account numbers with a hash (`Linearjeph::Prophecy::Client.hash_uid`) and leave out anything you do not need. A plain hash of a guessable value can be reversed, so add a secret of your own before hashing.

## Email Service

Send transactional email from your own verified domains (paid product, API key scope `email`).

```ruby
dom = lj.email.domains.create("acme.com") # publish dom["records"] in DNS, or lj.email.domains.auto_dns(dom["id"])
lj.email.domains.verify(dom["id"])
lj.email.send(from: "Acme <hello@acme.com>", to: "you@example.com", subject: "Welcome", html: "<p>Hi</p>",
              attachments: ["invoice.pdf"],     # file paths are base64 encoded for you
              idempotency_key: "order-42")      # a retry with the same key never sends twice
puts lj.email.usage["emails"]
```

A refused send raises `Linearjeph::ApiError` (`domain_not_verified`, `limit_reached`, `insufficient_credit`, `rate_limited`, `suspended`, ...).

## LJ Cards

Read your LJ Cards and pay for orders from them (API key scope `cards`, free, no product needed). The SDK is read only: creating, funding, closing, revealing and sharing cards stays in the dashboard. An order that needs a team approval answers HTTP 202 and the SDK returns a typed `approval pending` result instead of failing.

```ruby
lj.cards.list["results"].each { |card| puts "#{card['number_masked']} #{card['balance']}" }
lj.cards.get(7)
lj.cards.transactions(7, limit: 20, offset: 0)
res = lj.cards.pay("/api/v1/<your-order-route>", { "sku" => "..." }, card_id: 7)   # pay_with=ljcard, ljcard_id=7
puts "waiting for approval #{res.approval}" if res.is_a?(Linearjeph::ApprovalPending)
```

## LOF (Layers of Fintech)

Fintech security in one module: identifier tokens, masking, integer-kobo money, NUBAN checks and standard crypto (standard library only, safe anywhere), plus a server-side client (API key scope `lof`, active LOF subscription). Raw BVN, NIN, phone, email and account numbers never need to leave your system: send `lofh1_` tokens. Keep the `ljk_` key on your server, never in a browser or mobile app.

```ruby
tok = Linearjeph::Lof.tokenize("bvn", "222-1234-5678")      # lofh1_634bec07...
Linearjeph::Lof.mask("phone", "08031234567")                # +234803****567
Linearjeph::Lof::Money.parse("12.30")                       # Integer 1230; Floats are rejected
Linearjeph::Lof::Money.fee_bps(10_000, 150)                 # 150, half-up
Linearjeph::Lof::Money.allocate(100, [1, 1, 1])             # [34, 33, 33]
Linearjeph::Lof::Nuban.valid?("058", "0123456785")          # true

hash = Linearjeph::Lof::Crypto.hash_pin("482913")           # scrypt$32768$8$1$salt_b64$hash_b64
Linearjeph::Lof::Crypto.verify_pin("482913", hash)          # constant time
Linearjeph::Lof::Crypto.verify_webhook(secret, raw_body, signature_header, Time.now.to_i)   # t=<unix>,v1=<hmac-sha256 hex>
sealed = Linearjeph::Lof::Crypto.seal(key32, "secret", "user-1")   # lofe1.<nonce>.<ct>, AES-256-GCM
Linearjeph::Lof::Crypto.open(key32, sealed, "user-1")
```

PIN hashing is scrypt through `OpenSSL::KDF.scrypt` (N=2^15, r=8, p=1, 16-byte salt); hashes verify in the Go SDK too.

```ruby
lj = Linearjeph::Client.new                                 # LJ_API_KEY, LJ_BASE_URL
res = lj.lof.assess("event" => "transfer", "event_id" => "evt-123", "user_ref" => "u_9",
                    "identifiers" => [{ "kind" => "bvn", "token" => tok }], "amount_kobo" => 250_000, "kyc_tier" => 1, "channel" => "app")
res["decision"]                                             # allow | step_up | review | deny
lj.lof.outcome(res["assessment_id"], "legit")
lj.lof.check([{ "kind" => "bvn", "token" => tok }], ["102.89.33.7"])
lj.lof.report("kind" => "bvn", "token" => tok, "category" => "mule", "description" => "...")
lj.lof.posture(manifest)                                    # lof.manifest/1, never source code
lj.lof.ledger_snapshot("as_of" => "2026-12-20", "accounts" => accounts, "bank_balance_kobo" => 100, "tolerance_kobo" => 0)
lj.lof.sweep("from_ref" => "settlement", "to_ref" => "sweep", "amount_kobo" => 5000, "at" => "...", "reference" => "r1")
lj.lof.policy_get; lj.lof.policy_put(policy); lj.lof.overview
```

Writes carry an `Idempotency-Key` (`assess` uses your `event_id`; every write method takes an `idempotency_key:` keyword) and retry on 429, 5xx and network errors with backoff, so a repeat is never applied twice. A Float in any `*_kobo` field is refused before it is sent.

### LOF v2: cases, screening, vault, audit, rules, webhooks

```ruby
lj.lof.cases.list(status: "open"); lj.lof.cases.assign(7, "officer@bank.ng")
lj.lof.cases.note(7, "called the customer")
lj.lof.cases.resolve(7, "confirmed_fraud", note: "verified", report_to_consortium: true, category: "mule")
lj.lof.reports.str([7, 8], narrative)                       # DRAFT for your compliance officer; we never file
lj.lof.reports.ctr("2026-12-01", "2026-12-20")
csv = lj.lof.reports.download(12, "csv")
lj.lof.screen("Ada Obi", kind: "person", dob: "1980-01-02", country: "NG", threshold: 90)
lj.lof.screen_lists.create("staff", [{ "name" => "A B" }])
t = lj.lof.vault.tokenize("bvn", bvn)                       # lofv_...; card numbers are refused before sending
lj.lof.vault.detokenize(t["token"], "dispute 123")          # needs the lof_vault key scope
lj.lof.audit.append("staff:1", "limit.change", "acct:9", { "to" => 5000 })
lj.lof.rules.create("name" => "big night transfer", "when" => {}, "then" => { "decision" => "review" })
lj.lof.webhooks.create("https://hooks.bank.ng/lof", ["case.opened"])   # whsec_ secret shown once
lj.lof.webhooks.verify(secret, raw_body, request.headers["LOF-Signature"])
```

`lj.lof.reports` is now the report-drafts namespace; the list of your consortium reports moved to `lj.lof.consortium_reports`.

Check the audit chain yourself, without trusting the server: `Linearjeph::LofAuditApi.verify_chain(lj.lof.audit.export)` returns `{ok:, head_seq:, head_hash:, first_bad_seq:}`; pass `expected_head:` with the anchor hash from the daily email.

### Token, session and HTTP hardening helpers

All in `Linearjeph::Lof`, standard library only (OpenSSL).

```ruby
# JWT: the algorithms list is required, "none" is never accepted, key type must fit the algorithm
claims = Lof::Jwt.verify(token, keys_or_jwks, algorithms: ["ES256"], issuer: iss, audience: "api", max_age: 3600, leeway: 30)
jwt = Lof::Jwt.sign({ "sub" => "u1", "exp" => Time.now.to_i + 900 }, hmac_secret, "HS256", { "kid" => "k1" })   # also RS256, ES256, EdDSA

cookie = Lof::Session.sign("user:42", secret, 3600)         # HMAC + expiry (lofs1.<payload>.<mac>); Lof::Session.verify returns the value or nil
headers["Set-Cookie"] = Lof::Session.cookie("__Host-sid", cookie, max_age: 3600)   # Secure, HttpOnly, SameSite=Lax

first = Lof::Refresh.issue(store)                           # store: MemoryRefreshStore, or your own (find/save/consume/revoke_family/revoked?)
nxt = Lof::Refresh.rotate(first[:token], store)             # reusing first raises RefreshReuseError and revokes the family

csrf = Lof::Csrf.issue(session_id, secret)                  # HMAC-bound double submit; Lof::Csrf.verify_double_submit(...)
Lof::Nonce.check(nonce_store, nonce, 300)                   # false on replay
h = Lof::RequestSigning.sign("POST", "/internal/payout", body, secret)      # {"LOF-Signature" => "t=<unix>,v1=<hmac>"}
Lof::RequestSigning.verify(secret, "POST", "/internal/payout", body, headers, nonces: nonce_store)

r = Lof::Headers.secure                                     # {headers:, nonce:}  nonce-based CSP, HSTS, nosniff, ...
Lof::Waf.inspect(path: path, query: params, json: json)     # {score:, findings:}, report-only by default
target = Lof::Url.safe_outbound(user_url)                   # SSRF guard: https, public addresses only; connect to target[:ip]
redirect_to Lof::Url.safe_redirect(params[:next], ["app.example.ng", "*.example.ng"])
```

### Request guards and the policy bundle

`Lof::Guard` combines the signed policy bundle (per-endpoint rules: IP/CIDR, country, ASN, Tor, datacenter, bot and AI-agent policy, rate, hours, body size, WAF, challenge, assess), bot classification and `lofc_` pass verification, WAF, CSRF, a rate limit, a body limit and a tarpit. It fails open by default (800 ms timeout, logged warning) and adds `LOF-Request-Id` and security headers to every answer. The challenge pass is read from the `LOF-Challenge-Token` header (`pass_header` option; `LOF-Pass` is a deprecated alias) or the `lof_pass` cookie. Decisions: `allow`, `challenge` (401 + `LOF-Challenge: required`), `block` (403), `rate_limited` (429 + `Retry-After`), `tarpit` (delay, then 403).

```ruby
guard = Linearjeph::Lof::Guard.new(lj.lof, bundle_key: ENV["LOF_BUNDLE_KEY"],   # lofbk_..., from lj.lof.net.bundle_key (shown once)
                                   assess_routes: { "/api/transfers" => "transfer" }, waf: "block", tarpit: true)

# Rack (Sinatra, Rails middleware, config.ru)
use Linearjeph::Lof::Rack, guard

# Rails controller concern (no Rails needed at load time)
Linearjeph::Lof::Rails.guard = guard
class ApplicationController < ActionController::Base
  include Linearjeph::Lof::Rails::Guarded      # before_action :lof_guard!; override lof_account_ref
end
```

The bundle is verified (`HMAC-SHA256(bundle_key, canonical JSON)`), cached 60 s with `If-None-Match`, and an older bundle never replaces a newer one. Fields the contract text leaves open and this SDK assumes: `bans` `[{kind, value, action, scope, expires_at}]`, `allowlist`, `intel.indicators`, `intel.datacenter_cidrs_compact` as an Array or comma/space separated String; `**` matches zero or more segments.

Also included: `Lof::Kobo`, `Lof::KoboType` (ActiveRecord attribute type, `attribute :amount_kobo, Linearjeph::Lof::KoboType.new`) and `Lof::KoboValidator` (`validates :amount_kobo, kobo: { min: 100 }` after `KoboValidator` is loaded) refuse Floats for money; `Lof::RedactingFormatter` redacts BVN, phone, email, cards, keys and JWTs from any `Logger`; `Lof::Idempotency` and the `Lof::IdempotencyRack` middleware make your own money endpoints safe to retry (replay, 422 on a reused key, 409 while running).
