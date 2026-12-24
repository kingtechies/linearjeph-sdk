# LINEARJEPH SDKs: revenue forecasting, growth analytics and app monitoring

Official open-source SDKs for [LINEARJEPH](https://linearjeph.cc) in **Python, Node.js, Go, PHP, Ruby and the browser**.
Zero runtime dependencies. MIT licensed.

- **Prophecy (growth intelligence):** track signups, payments, subscriptions, feature use and API requests, scan your
  codebase locally, import your history, and get a **12-month MRR/ARR forecast with P10-P90 ranges**, churn and cohort
  retention, LTV and CAC payback, **feature impact** (which features earn money and which are dead weight), API health,
  security checks, niche benchmarks, an indicative valuation and a ranked 90-day plan. Built on statistics and simulation
  (time-series forecasting checked against your own past, Kaplan-Meier survival, Monte Carlo), not guesswork.
  [See a sample report](https://linearjeph.cc/prophecy).
- **Maintenance:** error tracking, performance timing, logs, tracing, cron heartbeats and dependency reporting.

## Install

| Language | Package | Install | Folder |
|---|---|---|---|
| Python 3.8+ | [`linearjeph` on PyPI](https://pypi.org/project/linearjeph/) | `pip install linearjeph` | [`python/`](python) |
| Node.js 18+ | `@linearjeph/sdk` | `npm install https://linearjeph.cc/sdk/linearjeph-sdk-1.4.0.tgz` | [`node/`](node) |
| Go 1.21+ | `github.com/kingtechies/linearjeph-sdk/go` | `go get github.com/kingtechies/linearjeph-sdk/go@v1.4.0` | [`go/`](go) |
| PHP 8.1+ / Laravel | `linearjeph/sdk` | `composer config repositories.linearjeph vcs https://github.com/kingtechies/linearjeph-php && composer require linearjeph/sdk:^1.4` | [`php/`](php) |
| Ruby 3.0+ / Rails | `linearjeph` gem | `curl -LO https://linearjeph.cc/sdk/linearjeph-1.4.0.gem && gem install ./linearjeph-1.4.0.gem` | [`ruby/`](ruby) |
| Browser | `prophecy.js` | `<script src="https://linearjeph.cc/sdk/prophecy.js"></script>` | — |

LOF-only and extra packages (registry where we have one, otherwise GitHub or a download):

| Language | Package | Install | Folder |
|---|---|---|---|
| Rust | `linearjeph-lof` (crates.io) | `cargo add linearjeph-lof` | [`rust/`](rust) |
| Java / Kotlin 17+ | `cc.linearjeph:linearjeph-lof` | download the jar from https://linearjeph.cc/sdk/ and add it to the classpath | [`java/`](java) |
| .NET 8 | `LinearJeph.Lof` | download the `.nupkg` from https://linearjeph.cc/sdk/, `dotnet nuget add source <folder>` | [`dotnet/`](dotnet) |
| Swift | `LinearJephLof` | SwiftPM `https://github.com/kingtechies/linearjeph-swift.git`, from `1.0.0` | [`swift/`](swift) |
| Dart / Flutter | `linearjeph_lof` | `linearjeph_lof: { git: { url: https://github.com/kingtechies/linearjeph-sdk.git, path: dart, ref: dart/v1.1.0 } }` | [`dart/`](dart) |
| MCP server | `@linearjeph/mcp-server` | `npx -y @linearjeph/mcp-server` | [`mcp-server/`](mcp-server) |

Every package can also be downloaded from https://linearjeph.cc/sdk/ (checksums: https://linearjeph.cc/sdk/SHA256SUMS).
All install routes per language: https://linearjeph.cc/docs/sdk/install. Each version is a GitHub Release on this repository
(tags `<language>/vX.Y.Z`, for example `go/v1.7.0`, `swift/v1.0.0`, `mcp/v0.3.0`) with the built artifact attached.

## Product SDKs and the `lj` command

Use Fix, Shield, Ops, Models, Agents, Comply and Email from your terminal and CI. Create a key in Dashboard > API keys, then:

```bash
pip install -U linearjeph        # or: npm install -g https://linearjeph.cc/sdk/linearjeph-sdk-1.4.0.tgz
lj login
lj shield gate --project 12 --fail-on high       # exit 1 on any high or critical finding
lj fix run --project 12 --issue "Checkout returns 500" --wait
lj ops status | lj models list | lj agents run 7 | lj comply export --out evidence.zip
```

Go (`products` package and `cmd/lj`), PHP (`LinearJeph\Products\Client`) and Ruby (`Linearjeph::Client`) ship the same client.
Guide: https://linearjeph.cc/docs/sdk/products

## Email Service

Send transactional email from your own verified domains with the same API key (scope `email`, paid plans from $49/month). Every SDK client has an `email` namespace: `send`, `domains` (list, create, get, verify, auto DNS, delete), `messages` and `usage`.

```python
from linearjeph import Client
lj = Client()
lj.email.domains.create("acme.com")      # publish the returned DNS records, then lj.email.domains.verify(id)
lj.email.send("Acme <hello@acme.com>", "you@example.com", "Welcome", html="<p>Hi</p>", idempotency_key="order-42")
```

```bash
lj email send --from "Acme <hello@acme.com>" --to you@example.com --subject Welcome --text "Hi" --attach invoice.pdf
lj email domains add acme.com | lj email domains verify 3 | lj email messages | lj email usage
```

`lj email send` exits 1 when the message is rejected (unverified domain, plan limit, suspended) and 2 on usage, auth or API errors. Go ships `lj email send` only.

## Prophecy in 30 seconds

```python
from linearjeph import prophecy

prophecy.init(ingest_key="lj_app_YOUR_KEY", secret_key="ljp_sk_YOUR_SECRET")  # secret key: server side only
prophecy.signup(user.id, plan="free", channel="google")
prophecy.feature("export-pdf", user.id)
prophecy.payment(user.id, 49.00, "USD", plan="pro")

print(prophecy.report()["report"]["headline"]["verdict"])
# "MRR $21.4k, growing 6.7% a month; forecast $39.4k MRR in 12 months (range $23.1k-$67.1k). ..."
```

The same functions exist in every SDK (`init`, `track`, `feature`, `signup`, `payment`, `subscription`, `churn`,
`identify`, `middleware`, `scan`, `importHistory`, `report`, `refresh`, `live`, `embedUrl`). The codebase scanner sends a
manifest of routes, dependencies and infrastructure, **never your source code or secret values**, and user ids are
hashed with SHA-256 before they leave your server.

Guide: https://linearjeph.cc/docs/sdk/prophecy · Monitoring docs: https://linearjeph.cc/docs/sdk

## Versions

Releases are tagged per SDK: `python/vX.Y.Z`, `node/vX.Y.Z`, `go/vX.Y.Z`, `php/vX.Y.Z`, `ruby/vX.Y.Z`. The PHP package is
also published from [kingtechies/linearjeph-php](https://github.com/kingtechies/linearjeph-php) (Packagist needs the
package at a repository root).

Keys live in Dashboard → Maintenance (ingest key) and Dashboard → Prophecy (secret key). Never commit them; load them from
environment variables.
