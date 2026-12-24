# linearjeph-lof (Java)

LOF (Layers of Fintech) SDK for Java 17+. Zero dependencies. Kotlin uses it as-is.
Package `cc.linearjeph.lof`. Contract: `docs/lof/CONTRACT.md`.

> `LofClient` and its `ljk_` API key are for **servers only**. Never put the key in an Android app or any client.

## Prophecy: ask in your own words (servers only)

Type a question the way you would say it out loud. You do not need to know any business or technical words. The answer comes in everyday language: what it is, what it means, what to do next and how far to rely on it.

```java
import cc.linearjeph.prophecy.*;

ProphecyClient p = ProphecyClient.fromEnv(); // LINEARJEPH_SECRET_KEY
OracleResult res = p.ask("Should I raise my price?");
res.plain().ifPresent(x -> System.out.println(x.means() + " " + x.next() + " " + x.trust()));
```

Also `report(section)`, `refresh()`, `live()`, `oracleTools()` and `oracle(tool, input, save)`. Errors are `LofException` (status, code, message) and never contain your key or input; 429, 5xx and network errors are retried. Any tool: pass its key, from `ToolKeys` or as a plain string, so a tool added later works without an upgrade. It needs a project secret key (`ljp_sk_...`), which must stay on your server.

Decision log (saved forecasts checked against what happened): `decisions(status)`, `createDecision(fields, key)`, `updateDecision(id, changes)`; `ask(question, traditions)`. Saved writes carry an `Idempotency-Key` (1 to 200 printable characters without spaces; a random one unless you pass your own) that retries reuse; the same key with different content is refused with 409 `idempotency_conflict`.

`ask` also takes an optional list of traditions it may suggest from (none means business tools only). That choice can reveal religion, so do not store or log it. In place of a question, pass a topic key from `start.topics`: `askTopic("runway")`.

Compatibility promise: every result carries a `version`. Within result version 1.x, fields and tools are only added, never renamed or removed. This SDK ignores fields it does not know and keeps the whole answer in `raw`.

Astrology, tarot and craft tools are traditions for reflection, not evidence. Before sending rows that point to people (learning, pattern and payment tools), replace names, emails and account numbers with a keyed hash and leave out anything you do not need.

There is no Prophecy tracking, scanner, middleware or command line in this package.

## Build and test (no Maven or Gradle needed)

```bash
./build.sh        # javac + plain test runner (reads src/test/resources/vectors.json)
./build.sh jar    # also writes out/linearjeph-lof.jar
```

`src/test/resources/vectors.json` is a copy of `docs/lof/vectors.json`. `build.sh` warns when they drift apart.
A `pom.xml` is included for Maven users (not exercised here, there is no Maven on the build machine).

## Use

```java
import cc.linearjeph.lof.*;

// Identifiers never leave your system raw: send tokens.
String token = Lof.tokenize("bvn", "222-1234-5678");     // lofh1_...
String shown = Lof.mask("phone", "08031234567");          // +234803****567

// Money is a long of kobo.
long kobo = Money.parse("12.30");                          // 1230
String text = Money.format(kobo);                          // "12.30"
long[] parts = Money.allocate(100, new long[] {1, 1, 1});  // 34, 33, 33
long fee = Money.feeBps(10_000, 150);                      // 150
long sum = Money.add(kobo, 5);                             // ArithmeticException on overflow

Nuban.valid("058", "0123456785");                          // true

// Server-side client. fromEnv() reads LJ_API_KEY and LJ_BASE_URL.
LofClient lof = LofClient.fromEnv();
Map<String, Object> req = new LinkedHashMap<>();
req.put("event", "transfer");
req.put("event_id", "evt_123");                            // also used as the Idempotency-Key
req.put("user_ref", "cus_42");
req.put("amount_kobo", 250_000L);
req.put("identifiers", List.of(Map.of("kind", "bvn", "token", token)));
Map<String, Object> decision = lof.assess(req);            // decision, score, reasons...
lof.outcome((String) decision.get("assessment_id"), "legit");
```

The client covers every customer endpoint in section 3: `status`, `overview`, `assess`, `outcome`, `assessments`,
`check`, `report`, `reports`, `policyGet`, `policyPut`, `posture`, `postureLatest`, `ledgerSnapshot`, `sweep`,
`ledger`, plus the public `contest`. Requests and responses are `Map`/`List` values, read and written by the
built-in `Json` class (integers stay `Long`, never a float). Every write sends an `Idempotency-Key`, reused across
retries. Retries (default 3) happen on 429, 5xx and network errors with exponential backoff and `Retry-After`.
Errors raise `LofException` with `status()` and `code()` (for example `plan_required` on 402). `http://` base URLs
are refused except for localhost.

## PIN hashing differs from the other SDKs

The contract format for the other SDKs is `scrypt$N$r$p$salt_b64$hash_b64`. The JDK has no scrypt and this package
takes no dependencies, so `LofCrypto.hashPin` uses **PBKDF2WithHmacSHA256, 600000 iterations, 16-byte salt**:

```
pbkdf2-sha256$600000$<salt_b64>$<hash_b64>
```

This format is **verified by the Java SDK only**. Hashes written by the other SDKs are scrypt, and `verifyPin`
returns false for them (and the reverse). Do not share one PIN column between a Java service and a service using
another LOF SDK. Verify is constant-time and rejects stored iteration counts above 5,000,000.

Other crypto: `verifyWebhook(secret, body, header, nowUnix[, toleranceS])` for `t=<unix>,v1=<hex>` headers
(HMAC-SHA256, `MessageDigest.isEqual`, 300 s default tolerance) and `seal(key32, plaintext, aad)` /
`open(key32, sealed, aad)` using AES-256-GCM with output `lofe1.<nonce_b64>.<ct_b64>` (standard base64).

## v2: cases, vault, audit, firewall guard (1.1.0)

Client namespaces (server side, `ljk_` key):

```java
lof.cases().list("open", 20, 0);                 lof.cases().resolve(id, "confirmed_fraud", "mule", true, "mule");
lof.reportDrafts().ctr("2026-12-01", "2026-12-31"); lof.reportDrafts().download(id, "xml");   // drafts only
lof.webhooks().create("https://example.ng/hook", List.of("case.opened"));
lof.screen("Ada Obi", "person", "1980-01-01", "NG", 90);
lof.vault().tokenize("bvn", raw);                lof.vault().detokenize(token, "dispute 123");   // needs lof_vault
lof.audit().append("admin", "limit_change", "cus_1", Map.of("to", 5L), null);
lof.rules().test(rule, request);
```

Consortium reports keep the v1 name `reports()`; regulatory drafts are `reportDrafts()`. Local checks:
`AuditChain.verifyChain(events)` (hash chain per section D) and `lof.webhooks().verify(secret, body, header, now)`.

### Token, session and HTTP helpers

```java
Jwt.Options o = new Jwt.Options().algorithms("RS256").issuer("https://id.example.ng").audience("api").leeway(30);
Map<String, Object> claims = Jwt.verify(token, Jwt.Keys.ofKids(Map.of("2026-12", rsaPublicKey)), o);
```

`Jwt` needs an explicit algorithm allowlist (never `none`), checks the token `alg` against the key type, refuses
`crit`, tokens over 8 KiB, HMAC secrets under 32 bytes, RSA under 2048 bits, and requires `exp`.
Also: `Session.sign/verify`, `Cookies.builder(...)` (`__Host-` aware), `RefreshTokens` (reuse revokes the family),
`Csrf`, `Nonce`, `RequestSigning`, `SecureHeaders.secure()`, `Waf`, `Urls.safeOutbound(url)` (resolves DNS and
refuses private, loopback, link-local, CGNAT, ULA and embedded-IPv4 addresses; connect to the returned address, not
the host name) and `Urls.safeRedirect(target, allowedHosts, fallback)`.

### Per-endpoint firewall guard

```java
LofClient lof = LofClient.fromEnv();
LofGuard guard = new LofGuard(new LofGuard.Config()
        .client(lof, System.getenv("LJ_BUNDLE_KEY"))   // signed bundle, assess, event reporting
        .wafMode(Waf.Mode.REPORT));                      // BLOCK to enforce
Decision d = guard.check(GuardRequest.builder("POST", "/api/transfers/9").ip(ip).accountId(user).build());
if (!d.allowed()) respond(d.status(), d.headers(), d.body());
```

The guard reads the browser challenge pass from the `LOF-Challenge-Token` header (the Servlet and Spring filters forward all headers). Set `Config.passVerifier(token -> ...)` to verify it, for example with `bot/verify`; an unverified token never lifts a challenge, and `challengePassed(true)` on the request still works. `Config.passHeader(name)` changes the header.

`LofGuard` is framework-neutral. The bundle is verified (HMAC-SHA256 over canonical JSON, section R) before use, cached
60 s with ETag, and evaluated locally: deny lists, geo/ASN, Tor/datacenter, AI agents, bots, rate, hours, body size,
WAF, challenge, assess. Decisions: `allow`, `challenge` (401 + `LOF-Challenge: required`), `block` (403),
`rate_limited` (429 + `Retry-After`), `tarpit`. Every decision carries `LOF-Request-Id`. Defaults are fail-open (a
warning goes to `Config.warn`) with an 800 ms assess timeout; `failOpen(false)` refuses with 503 instead.

Assumptions where the contract is silent: intel lists are CIDR strings; `indicators` are strings or
`{value|ip|cidr, expires_at}`; `country_allow` with an unknown country refuses; `bots: allow_verified` challenges
unverified bots; `**` matches zero or more segments.

### Servlet and Spring adapters (not in the default build)

`src/adapters/` holds `LofServletFilter` (any Jakarta Servlet 5+/6 container) and `LofSpringFilter`
(`OncePerRequestFilter`, Spring 6 / Boot 3), sharing `ServletBridge`. They need `jakarta.servlet` (and `spring-web`),
which this package never requires, so the default build ignores them. To compile them, put the jars on `-cp`:

```bash
./build.sh -cp /path/to/jakarta.servlet-api-6.0.0.jar                       # Servlet filter
./build.sh jar -cp /path/to/jakarta.servlet-api-6.0.0.jar:/path/to/spring-web-6.1.0.jar   # plus Spring, added to the jar
```

(or set `LOF_ADAPTER_CP`). Without `-cp`, copy the files into your own project. In this repo they were compiled only
against hand-written stubs of the servlet and Spring APIs, not the real jars.

### Extras

`Redactor.redact(line)` / `redactValue(map)` mask keys, tokens, JWTs, emails, phones, BVN-shaped numbers and card
numbers (Luhn checked) in logs. `MoneyJdbc.setKobo/getKobo` keep money as integer kobo and refuse `double`, `float` and
fractional decimals. `IdempotencyGuard.execute(key, requestDescription, op)` runs a money operation once per key and
refuses key reuse with a different request.

## License

MIT, see `LICENSE`.
