# linearjeph: revenue forecasting, growth analytics and monitoring for Python apps

The official Python SDK for [LINEARJEPH](https://linearjeph.cc). One package, no runtime dependencies, Python 3.8+.

- **Prophecy** (growth intelligence): track signups, payments, subscriptions and feature use, scan your codebase locally,
  import your history, and get a 12-month **MRR/ARR forecast with P10-P90 ranges**, churn and cohort retention, LTV,
  feature impact (which features earn and which are dead weight), API health, security checks, an indicative valuation
  and a ranked 90-day plan. Statistics and simulation, not guesswork. [See a sample report](https://linearjeph.cc/prophecy).
- **Maintenance**: error tracking, performance timing, logs, cron heartbeats and dependency reporting.
- Works with Django, Flask, FastAPI/Starlette and any WSGI or ASGI app.

```
pip install linearjeph
```

## Prophecy quick start

```python
from linearjeph import prophecy

prophecy.init(ingest_key="lj_app_YOUR_KEY", secret_key="ljp_sk_YOUR_SECRET")  # secret: server side only
prophecy.signup(user.id, plan="free", channel="google")
prophecy.feature("export-pdf", user.id)
prophecy.payment(user.id, 49.00, "USD", plan="pro")

report = prophecy.report()["report"]  # the latest projection
print(report["headline"]["verdict"])
```

Scan the codebase (sends a manifest of routes, dependencies and infrastructure, never your source code):
`python -m linearjeph.prophecy scan . --send`. Full guide: https://linearjeph.cc/docs/sdk/prophecy

## Monitoring quick start

```python
import linearjeph
linearjeph.init("lj_app_YOUR_KEY", release="1.4.2", environment="production")
linearjeph.capture_exception()  # or let unhandled exceptions be captured automatically
```

Get the key from Dashboard > Maintenance > your application. The endpoint defaults to `https://linearjeph.cc`.

- `capture_message("text")`, `heartbeat("nightly-job", "ok", interval_s=3600)`, `report_packages()`.
- Cron: `@linearjeph.monitor("nightly", interval_s=86400)` sends ok/error automatically.
- Performance: `with linearjeph.start_transaction("checkout"): ...`
- Django: add `"linearjeph.integrations.django.LinearjephMiddleware"` to `MIDDLEWARE`.
- FastAPI/Starlette: `app.add_middleware(linearjeph.integrations.asgi.LinearjephASGIMiddleware)`.
- Flask: `linearjeph.integrations.flask.init_app(app)`.
- Options: `sample_rate`, `traces_sample_rate`, `before_send`, `scrub_keys`, `max_queue`, `retries`, `debug`.
- Events are sent from a background thread (bounded queue, retry with backoff, 401 stops sending) and flushed at exit. The SDK never raises into your code.

Full documentation: `docs/sdk/python.md` in the repository, or https://linearjeph.cc/docs/sdk/python. Tests: `python -m pytest packages/sdk-python`. MIT licensed.

## Prophecy (growth intelligence, $500/month)

Tracks users, payments, feature use and API traffic, scans your codebase locally and returns a forecast report. Full guide: https://linearjeph.cc/docs/sdk/prophecy

```python
from linearjeph import prophecy
prophecy.init(ingest_key=os.environ["LINEARJEPH_INGEST_KEY"], secret_key=os.environ.get("LINEARJEPH_SECRET_KEY"))
prophecy.signup(user.id, plan="free", channel="ads")
prophecy.payment(user.id, 29, "USD", plan="pro")
prophecy.feature("export-csv", user.id)
prophecy.send_manifest(prophecy.scan("."))
report = prophecy.report()            # secret key, server side only
```

Requests: Django `MIDDLEWARE += ["linearjeph.prophecy.django.ProphecyMiddleware"]`, Flask `prophecy.middleware.init_flask(app)`, FastAPI/Starlette `app.add_middleware(prophecy.middleware.ASGIMiddleware)`, any WSGI app `prophecy.middleware.WSGIMiddleware(app)`. CLI: `python -m linearjeph.prophecy scan [dir] [--send]`, `python -m linearjeph.prophecy import events history.csv`. User ids are SHA-256 hashed by default.

## Product SDKs and the lj command

Free with the Fix, Shield, Ops, Models, Agents and Comply products (the Email Service is a paid product, see below). Create an API key (`ljk_...`) in the dashboard under API keys, with the scopes you need.

```python
from linearjeph import Client
lj = Client()                                    # reads LJ_API_KEY and LJ_BASE_URL
job = lj.fix.create_job(source_id="gh:acme/app", issue="Checkout returns 500 for empty carts")
job = lj.fix.wait(job["id"], timeout=1800)       # done, accepted, failed, rejected, cancelled, or pr_open
scan = lj.shield.wait_scan(lj.shield.vibe_scan(12)["id"])
blocking = lj.shield.gate(scan, fail_on="high")  # findings at or above high
lj.request("GET", "fixops/jobs", query={"status": "failed"})   # anything not wrapped
```

Errors raise `linearjeph.ApiError` with `status`, `code` and `message`. GET requests retry on 429 and 5xx (3 tries).

```
pip install linearjeph
lj login                                     # saves the key to ~/.config/linearjeph/credentials (mode 0600)
lj whoami
lj fix run --project 3 --issue "Login fails on Safari" --wait
lj shield gate --project 12 --fail-on high   # exit 1 if any finding is high or critical
lj shield findings --severity medium
lj ops status | lj ops incidents | lj ops backup 4
lj models list | lj agents run 7 --wait | lj comply export --out audit.zip
lj api GET fixops/jobs --json
```

Exit codes: 0 ok, 1 gate or job failed, 2 usage, auth or API error. Add `--json` for raw JSON. The key comes from `--key`, then `LJ_API_KEY`, then the credentials file.

CI example (GitHub Actions):

```yaml
- run: pip install linearjeph
- run: lj shield gate --project ${{ vars.LJ_SHIELD_PROJECT }} --fail-on high
  env:
    LJ_API_KEY: ${{ secrets.LJ_API_KEY }}
```

GitLab CI: `script: [pip install linearjeph, "lj fix run --project $LJ_PROJECT --issue \"$CI_COMMIT_TITLE\" --wait"]` with `LJ_API_KEY` as a masked variable.

## Email Service

Send transactional email from your own verified domains (paid product, API key scope `email`).

```python
from linearjeph import Client
lj = Client()
dom = lj.email.domains.create("acme.com")        # publish dom["records"] in DNS, or lj.email.domains.auto_dns(dom["id"])
lj.email.domains.verify(dom["id"])
lj.email.send("Acme <hello@acme.com>", "you@example.com", "Welcome", html="<p>Hi</p>",
              attachments=["invoice.pdf"], idempotency_key="order-42")
print(lj.email.usage()["emails"])
```

```
lj email send --from "Acme <hello@acme.com>" --to you@example.com --subject Welcome --text "Hi" --attach invoice.pdf
lj email domains add acme.com | lj email domains verify 3 | lj email messages | lj email usage
```

`lj email send` exits 1 when the message is rejected, 2 on usage, auth or API errors.

## LJ Cards

Read your LJ Cards and pay for orders from them (API key scope `cards`, free, no product needed). The SDK is read only: creating, funding, closing, revealing and sharing cards stays in the dashboard. An order that needs a team approval answers HTTP 202 and the SDK returns a typed `approval pending` result instead of failing.

```python
from linearjeph import Client, ApprovalPending
lj = Client()
for card in lj.cards.list()["results"]:
    print(card["number_masked"], card["balance"], card["currency"])
lj.cards.get(7)
lj.cards.transactions(7, limit=20, offset=0)
res = lj.cards.pay("market/<your-order-route>", {"sku": "..."}, card_id=7)   # pay_with=ljcard, ljcard_id=7
if isinstance(res, ApprovalPending):
    print("waiting for approval", res.approval)
```

```
lj card list | lj card show 7 | lj card transactions 7 --limit 20     # add --json for raw JSON
```

## LOF (Layers of Fintech)

Fintech security helpers, a risk API client and a local code scanner (API key scope `lof`, paid product).

```python
from linearjeph import Client, lof
lof.tokenize("bvn", "222-1234-5678")        # lofh1_...: send tokens, never raw BVN, NIN, phone, email or account numbers
lof.money.parse("12.30")                    # 1230 kobo; a float raises TypeError
lof.money.allocate(100, [1, 1, 1])          # [34, 33, 33]
lof.nuban.valid("058", "0123456785")        # True
lof.crypto.verify_webhook(secret, body, header)

lj = Client()
r = lj.lof.assess(event="transfer", event_id="tx_9001", user_ref="u42", amount_kobo=250000, kyc_tier=1,
                  identifiers=[{"kind": "bvn", "value": bvn}], ip="102.89.33.7")   # the value is tokenised locally
```

```
lj lof scan .            # local report; builds lof.manifest/1 (names, counts, paths, never source code)
lj lof scan . --send     # post the manifest and print your red/amber/green posture
lj lof kobo-plan . --dialect postgres   # expand/backfill/verify/contract SQL for each float money column
```

### LOF v2 (1.6.0)

```python
lj.lof.cases.list(status="open"); lj.lof.screen("Aminu Dantata", kind="person", threshold=90)
t = lj.lof.vault.tokenize("bvn", "22212345678")                       # card numbers are refused locally
lj.lof.audit.verify_chain(lj.lof.audit.list(from_seq=1)["events"])    # recomputed locally, no network
lj.lof.webhooks.verify(secret, raw_body, request.headers["LOF-Signature"])

from linearjeph.lof import jwt, session, refresh, csrf, headers, waf, url
claims = jwt.verify(token, {"k1": secret}, algorithms=["HS256"], issuer="api", audience="app")   # never "none"
url.safe_outbound("https://partner.example.com/hook")                 # SSRF guard (DNS resolved, private ranges refused)
url.safe_redirect(next_url, ["app.example.com"])                      # open-redirect guard
```

Guards (every framework import is lazy; fail open by default, 800 ms network timeout):

```python
from linearjeph.lof.guards import LofGuard, LofWsgiMiddleware, LofAsgiMiddleware
guard = LofGuard(client=lj, bundle_key=os.environ["LOF_BUNDLE_KEY"], waf="report",
                 assess_routes={"/api/transfers/*": lambda r: {"event": "transfer", "event_id": r.request_id, "ip": r.ip}})
app.wsgi_app = LofWsgiMiddleware(app.wsgi_app, guard)         # Flask, Pyramid, Bottle, any WSGI
app = LofAsgiMiddleware(app, guard)                           # Starlette, FastAPI, any ASGI
# Django: MIDDLEWARE += ["linearjeph.lof.guards.django.LofMiddleware"]; LOF_GUARD = {...}; @lof_protect(assess=...)
# Flask:  from linearjeph.lof.guards.flask import LofFlask; LofFlask(app, guard=guard)
# FastAPI: Depends(linearjeph.lof.guards.fastapi.lof_dependency(guard, assess="transfer"))
```

Extras: `lof.idempotency.IdempotencyMiddleware` (money routes), `lof.logfilter.install()` (PII out of logs), `lof.validators` (refuse float money in Django and SQLAlchemy models), `lof.tasks.guarded_payout` (assess before a payout job), `lof.receiver.WebhookReceiver` (rotation and dedupe). `lof.jwt` RS256, ES256 and EdDSA need `pip install cryptography` (HS256 does not).

Standard library only. PIN hashing uses argon2id when `argon2-cffi` is installed, otherwise scrypt (N=2^15, r=8, p=1). `lof.crypto.seal` and `open` (AES-256-GCM) need `pip install cryptography`.
