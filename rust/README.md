# linearjeph-lof (Rust)

LOF (Layers of Fintech) SDK for Rust. Crate `linearjeph-lof`, library `linearjeph_lof`. Contract: `docs/lof/CONTRACT.md`.

> The `Client` and its `ljk_` API key are for **servers only**. Never ship the key in a browser, mobile app or desktop client.

## Prophecy: ask in your own words (servers only)

Type a question the way you would say it out loud. You do not need to know any business or technical words. The answer comes in everyday language: what it is, what it means, what to do next and how far to rely on it.

```rust
use linearjeph_lof::prophecy::Client;

let p = Client::from_env()?; // LINEARJEPH_SECRET_KEY
let res = p.ask("Should I raise my price?")?;
if let Some(x) = res.plain {
    println!("{} {} {}", x.means, x.next, x.trust);
}
```

Part of the `client` feature. Also `report`, `refresh`, `live`, `oracle_tools` and `oracle(tool, &input, save)`. Errors are `LofError` and never contain your key or input; 429, 5xx and network errors are retried. Any tool: pass its key, from `prophecy::tool` or as a plain string, so a tool added later works without an upgrade. It needs a project secret key (`ljp_sk_...`), which must stay on your server. The module does not compile for Android, iOS or wasm; if you build those targets, turn the `client` feature off.

Decision log (saved forecasts checked against what happened): `decisions(status)`, `create_decision(&fields, key)`, `update_decision(id, &changes)`; `ask(question, &traditions)`; `oracle_saved(tool, &input, key)` for your own key. Saved writes carry an `Idempotency-Key` (1 to 200 printable characters without spaces; a random one unless you pass your own) that retries reuse; the same key with different content is refused with 409 `idempotency_conflict`.

`ask` also takes an optional list of traditions it may suggest from (none means business tools only). That choice can reveal religion, so do not store or log it. In place of a question, pass a topic key from `start.topics`: `ask_topic("runway")`.

Compatibility promise: every result carries a `version`. Within result version 1.x, fields and tools are only added, never renamed or removed. This SDK ignores fields it does not know and keeps the whole answer in `raw`.

Astrology, tarot and craft tools are traditions for reflection, not evidence. Before sending rows that point to people (learning, pattern and payment tools), replace names, emails and account numbers with a keyed hash and leave out anything you do not need.

There is no Prophecy tracking, scanner, middleware or command line in this package.

## Install

```toml
[dependencies]
linearjeph-lof = "1.2.0"
# tokens, money, nuban and crypto only (no HTTP client, no ureq):
# linearjeph-lof = { version = "1.2.0", default-features = false }
```

Dependencies are pinned to exact versions (`=`): `sha2 0.10.9`, `hmac 0.12.1`, `aes-gcm 0.10.3`, `scrypt 0.11.0`,
`base64 0.22.1`, `subtle 2.6.1`, and, with feature `client` (default): `serde 1.0.228`, `serde_json 1.0.145`,
`ureq 2.12.1` (rustls). `Cargo.lock` is committed.

Optional features (all exact-pinned, none on by default): `jwt-rs256` (`rsa =0.9.10`, verify only), `jwt-es256`
(`p256 =0.13.2`), `jwt-eddsa` (`ed25519-dalek =2.2.0`), `tower` (`tower-layer =0.3.3`, `tower-service =0.3.3`,
`http =1.4.0`), `tracing-redact` (`tracing-subscriber =0.3.23`, fmt only). These stay on the sha2 0.10 line of
RustCrypto, matching the existing pins. Feature `json` (implied by `client`) adds `serde`/`serde_json` for the
helpers that need JSON.

## Use

```rust
use linearjeph_lof::{crypto, lof, money, nuban, Client};
use serde_json::json;

let token = lof::tokenize("bvn", "222-1234-5678")?;          // lofh1_...
let shown = lof::mask("phone", "08031234567")?;              // +234803****567

let kobo = money::parse("12.30")?;                           // 1230_i64
assert_eq!(money::format(kobo), "12.30");
let parts = money::allocate(100, &[1, 1, 1])?;               // [34, 33, 33]
let fee = money::fee_bps(10_000, 150)?;                      // 150
let sum = money::add(kobo, 5)?;                              // Err(LofError::Overflow) on overflow
assert!(nuban::valid("058", "0123456785"));

let stored = crypto::hash_pin("123456")?;                    // scrypt$32768$8$1$salt_b64$hash_b64
assert!(crypto::verify_pin("123456", &stored));
assert!(crypto::verify_webhook(secret, body, header, now_unix, 300));
let sealed = crypto::seal(&key32, b"plaintext", b"aad")?;    // lofe1.<nonce_b64>.<ct_b64>
let plain = crypto::open(&key32, &sealed, b"aad")?;

// Server-side client: reads LJ_API_KEY and LJ_BASE_URL.
let lof = Client::from_env()?;
let decision = lof.assess_typed(&json!({
    "event": "transfer", "event_id": "evt_123", "user_ref": "cus_42",
    "amount_kobo": 250_000,
    "identifiers": [{"kind": "bvn", "token": token}],
}), None)?;                                                   // event_id doubles as Idempotency-Key
lof.outcome(&decision.assessment_id, "legit", None)?;
```

`Client` covers every customer endpoint: `status`, `overview`, `assess`/`assess_typed`, `outcome`, `assessments`,
`check`, `report`, `reports`, `policy_get`, `policy_put`, `posture`, `posture_latest`, `ledger_snapshot`, `sweep`,
`ledger`, and the public `contest`. Every write sends an `Idempotency-Key`, reused across retries. GETs and writes
retry (default 3) on 429, 5xx and network errors with exponential backoff and `Retry-After`. `http://` base URLs are
refused except for localhost; redirects are not followed; the key is never printed by `Debug`.

PIN hashes are exactly `scrypt$N$r$p$salt_b64$hash_b64` with N=2^15, r=8, p=1, a 16-byte salt and 32-byte hash.
Verification is constant-time and refuses stored parameters above N=2^17, r=16, p=4.

## v2 (1.1.0): wider coverage, hardening helpers, per-endpoint guard

### Client methods (contract section F)

`cases_list/get/assign/note/resolve`, `reports_str/ctr/list/download`, `webhooks_list/create/delete/test/deliveries`,
`screen`, `screen_lists_list/create/delete`, `screen_status`, `vault_tokenize/detokenize/delete/stats`,
`audit_append/list/verify/export`, `rules_list/create/update/delete/test`, `net_policy_bundle(etag)` and
`net_events(batch)`. Writes carry an `Idempotency-Key` (DELETE included). Downloads (`reports_download`,
`audit_export`) return text. Local helpers: `audit::verify_chain(&events)` (section D, hash chain with the
genesis `0`x64 anchor) and `webhooks::verify(secret, body, header, now)` for the `LOF-Signature` header.

### Hardening helpers (section J)

| Module | What it does |
|---|---|
| `jwt` | `verify(token, &keys, &Options)` with a **required** allowlist (`none` and unknown names refused when you build `Options`), `crit` rejected, 8 KiB cap, `exp` required, leeway at most 60 s, `iss`/`aud`/`max_age`. A `Key` verifies only its own family (HMAC key for HS256, RSA for RS256, ...), so alg/key confusion fails closed. `kid` rotation. `sign_hs256` always; `sign_es256`/`sign_eddsa` with their features; RS256 is verify-only. HMAC secrets must be 32+ bytes. |
| `session` | `sign(value, secret, ttl, now)` / `verify(token, secret, now)`, and a `Cookie` builder (Secure, HttpOnly, SameSite=Lax by default, `__Host-` prefix rules, injection refused). |
| `csrf` | HMAC-bound double-submit tokens: `issue(session_id, secret)`, `verify(session_id, secret, cookie, field)`. |
| `refresh` | `issue`, `rotate` with reuse detection: replaying an old token revokes the whole family. `RefreshStore` trait, `MemoryStore` for tests. |
| `replay` | `check(&NonceStore, nonce, ttl, now)`; `sign_request` / `verify_request` over method, path, body hash and timestamp. |
| `headers` | `secure(&Options)` returns nonce-based CSP, HSTS and the usual headers, plus the nonce. |
| `waf` | `inspect(&strings)` scores SQLi, XSS, traversal and command-injection patterns (double percent-decode); `json_strings(body)`. Report-only unless a route says `block`. |
| `url` | `safe_outbound(url)` resolves DNS with the system resolver and refuses private, loopback, link-local (incl. 169.254.169.254), CGNAT, multicast and embedded-IPv4 IPv6 forms; connect to the returned `addrs`, not the name. `safe_redirect(target, allowed_hosts)`. |

### Policy bundle and guard (sections O and R)

`bundle::verify_bundle(&bundle, key)` checks `HMAC-SHA256(bundle_key, canonical(bundle without "signature"))`
(sorted keys, no spaces, raw UTF-8, integers only; the reference signature is reproduced against Python in the
tests). `Guard` loads a verified bundle (`set_bundle`, or `refresh(&client, now)` with ETag and a 60 s cache),
matches the first route (bundle order; `*` = one segment, `**` as last segment = the rest including nothing, so
`/api/**` matches `/api`; case-insensitive, `..` and percent-encoding resolved) and decides with
`firewall::evaluate`, a port of the server's `lofwall/evaluate.py` checked against
`docs/lof/vectors-v2-firewall.json`: bans (unless allow-listed) and intel indicators, maintenance lockdown, virtual
patches, money kill switch, then `ip_deny`, `ip_allow`, `country_deny`, `country_allow`, `asn_deny`, `block_tor`,
`block_datacenter`, `ai_agents`, `bots`, `rate`, `hours`, `max_body_kb`, `waf`, `require_challenge`,
`assess_event`. Routes with `mode: "report"` never enforce (`allow` with reason `report:<code>`). Decisions carry
`rule` and a stable `reason` code.

```rust
use linearjeph_lof::guard::{Guard, GuardConfig, GuardRequest, Action};

let guard = Guard::new(GuardConfig::new(&bundle_key));   // fail-open until a bundle is loaded
guard.refresh(&client, now)?;                              // verified, ETag + 60 s cache
let d = guard.decide(&GuardRequest { method: "POST".into(), path: "/api/transfers/9".into(),
    ip: Some(ip), ..Default::default() });
match d.action {
    Action::Allow => { /* proceed */ }
    Action::Challenge | Action::Block | Action::RateLimited | Action::Tarpit => {
        // answer d.status with d.headers (LOF-Request-Id always present, Retry-After for 429)
    }
}
guard.record(&req, status);                                // bounded event queue
guard.flush_events(&client, 500)?;                         // POST net/events in a batch
```

The tower `GuardLayer` reads the browser challenge pass from the `LOF-Challenge-Token` header into `GuardRequest.pass_token` (`GuardLayer::pass_header` changes the name). Install `guard.set_pass_verifier(Box::new(|t| ...))` to verify it; an unverified token never lifts a challenge, and `challenge_passed: true` still works.

Notes: `hours.tz` uses a built-in table (fixed zones plus US and EU daylight rules); a zone outside it is read as
UTC, like the server does for unknown zones. Indicators are `{type:"ip"|"cidr", value, expires_at?}` and block.
`datacenter_cidrs_compact` may be a list or a comma/space separated string. With no bundle the guard allows
(`no_bundle`) or, with `fail_open = false`, answers 503 (`bundle_unavailable`). `assess_event` is returned for the
caller to run, or install `guard.set_assessor(...)`. The guard counts rate windows in memory; pass
`rate_ip_count` / `rate_account_count` on `GuardRequest` to supply your own (shared) counters.

### tower (feature `tower`)

```rust
let guard = std::sync::Arc::new(guard);
let svc = tower::ServiceBuilder::new()
    .layer(linearjeph_lof::tower::GuardLayer::new(guard).trusted_ip_header("x-forwarded-for"))
    .service(inner);
```

The client IP comes from a `SocketAddr` request extension, or from the header you name (only behind a proxy you
control). Refused requests get `ResBody::default()` and the decision headers. `Action::Tarpit` is kept for compatibility but the
server evaluator never returns it.

### Extras

* `kobo::Kobo`: serde newtype for `i64` kobo. Floats (even `100.0`), strings and out-of-range numbers fail to deserialize.
* `redact`: `redact_text`, `RedactWriter<W: io::Write>`, `Secret<T>`; masks `ljk_`/`whsec_`/`lofbk_`/`lofr1_`
  secrets, bearer tokens, e-mail, 11-digit identifiers and Luhn-valid card numbers. Feature `tracing-redact`
  adds `RedactMakeWriter` for `tracing_subscriber::fmt().with_writer(...)`.
* `idempotency::IdempotencyCache`: run a closure once per key; same key and request replays the result,
  a different request is a `Conflict`, a concurrent duplicate is `InFlight`, failures are not cached.
* `url::is_blocked_ip`, `guard::classify_user_agent` (AI crawlers and agents, automation tools).

The SDK's own reference values were computed independently with Python.

## Test

```bash
cargo test                          # includes the vectors in tests/vectors.json and local mock-server client tests
cargo test --all-features           # adds RS256/ES256/EdDSA, tower and tracing-redact
cargo clippy --all-targets --all-features -- -D warnings
```

`tests/vectors.json` is a copy of `docs/lof/vectors.json`; keep it in sync. The scrypt tests are slow in debug builds
(about 15 s); `cargo test --release` is faster.

## License

MIT, see `LICENSE`.
