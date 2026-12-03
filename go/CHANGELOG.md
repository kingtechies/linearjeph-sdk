# Changelog

## 1.4.0

Adds the Email Service to the `products` client: `c.Email.Send(ctx, products.Message{...})` (attachments from `AttachmentFromFile` or `AttachmentFromBytes`, `IdempotencyKey` sent as the `Idempotency-Key` header), `c.Email.Domains.List/Create/Get/Verify/AutoDNS/Delete`, `c.Email.Messages.List/Get`, `c.Email.Usage`, and `RequestWithHeaders`. `cmd/lj` gets `lj email send` (exit 1 when the message is rejected: unverified domain, plan limit, rate limit, suspended; 2 for usage, auth and API errors). Needs an API key with the `email` scope.

## 1.3.0

Adds the product API client in the new `products` subpackage: `products.New(products.Options{...})` with the `Fix`, `Shield`, `Ops`, `Models`, `Agents` and `Comply` namespaces, a generic `Request`, `Whoami`, a typed `*ApiError`, GET retries (429 and 5xx, honours Retry-After), `Fix.Wait` and `Shield.Gate`. Adds a small `lj` command for CI (`whoami`, `shield gate`, `fix run --wait`) in `cmd/lj`. No changes to the existing API.

## 1.2.0

Adds Prophecy (growth intelligence) in the new `prophecy` subpackage: event, payment and feature tracking, `prophecy.Middleware`, a local codebase scanner (`prophecy.Scan`, manifest only, never source), history import, and report, refresh, live and embed calls. CLI: `go run github.com/kingtechies/linearjeph-sdk/go/prophecy/cmd/prophecy scan [dir] [--send]`. No changes to the existing API.

## 1.1.0

Adds metrics, structured logs, tracing, cron check-ins, release and deploy markers and health checks. `monitor` now sends start, ok and fail check-ins with the run duration. Full notes: docs/sdk/CHANGELOG.md.

## 1.0.0

Error tracking, performance transactions, heartbeats and dependency reporting.
