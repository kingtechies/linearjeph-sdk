

## Prophecy: ask in your own words

Type a question the way you would say it out loud. You do not need to know any business or technical words. The answer comes in everyday language: what it is, what it means, what to do next and how far to rely on it.

```php
$p = new Linearjeph\Prophecy\Client(['secretKey' => getenv('LINEARJEPH_SECRET_KEY')]); // server side only
$res = $p->ask('Should I raise my price?');
echo $res->plain?->means, "\n", $res->plain?->next, "\n", $res->plain?->trust, "\n";
```

Any tool: `$p->oracle('decide.runway', $input, save: true)`; the list: `$p->oracleTools()`. Helpers are grouped as `start`, `quantum`, `physics`, `decide`, `patterns`, `learn`, `mind`, `seo`, `machines`, `industry`, `sky`, `almanac`, `cards`, `craft`, `faith`, in camelCase, for example `$p->decide()->choice($input)`. A `DateTimeInterface` is sent as date and time; use `new OracleDate($day)` for a day. Refusals throw `ProphecyException` (`status()`, `errorCode()`) and never contain your key or input.

Command line (needs `LINEARJEPH_SECRET_KEY`). It prints the plain explanation; add `--json` for the full result:

    echo '{"question":"Should I raise my price?"}' | prophecy oracle start.ask --input -
    prophecy oracle tools
    prophecy oracle decide.choice --input choice.json --json

Decision log (saved forecasts checked against what happened): `$p->decisions($status)`, `$p->createDecision($fields, $idempotencyKey)`, `$p->updateDecision($id, $changes)`; `$p->ask($question, $traditions)`. Saved writes carry an `Idempotency-Key` (1 to 200 printable characters without spaces; a random one unless you pass your own) that retries reuse; the same key with different content is refused with 409 `idempotency_conflict`.

`ask` also takes an optional list of traditions it may suggest from (none means business tools only). That choice can reveal religion, so do not store or log it. In place of a question, pass a topic key from `start.topics`: `ask(topic: 'runway')`.

Compatibility promise: every result carries a `version`. Within result version 1.x, fields and tools are only added, never renamed or removed. This SDK ignores fields it does not know, and the whole answer stays available in `$res->raw`, so a new field or tool works without an upgrade.

Astrology, tarot and craft tools are traditions for reflection, not evidence. Before sending rows that point to people (learning, pattern and payment tools), replace names, emails and account numbers with a hash (`Client::hashUid`) and leave out anything you do not need. A plain hash of a guessable value can be reversed, so add a secret of your own before hashing.

## Email Service

Send transactional email from your own verified domains (paid product, API key scope `email`).

```php
$dom = $lj->email->domains->create('acme.com');  // publish $dom['records'] in DNS, or $lj->email->domains->autoDns($dom['id'])
$lj->email->domains->verify($dom['id']);
$lj->email->send([
    'from' => 'Acme <hello@acme.com>', 'to' => 'you@example.com', 'subject' => 'Welcome', 'html' => '<p>Hi</p>',
    'attachments' => ['/path/invoice.pdf'],      // file paths are base64 encoded for you
    'idempotency_key' => 'order-42',             // a retry with the same key never sends twice
]);
print_r($lj->email->usage()['emails']);
```

A refused send throws `ApiError` (`domain_not_verified`, `limit_reached`, `insufficient_credit`, `rate_limited`, `suspended`, ...).

## LJ Cards

Read your LJ Cards and pay for orders from them (API key scope `cards`, free, no product needed). The SDK is read only: creating, funding, closing, revealing and sharing cards stays in the dashboard. An order that needs a team approval answers HTTP 202 and the SDK returns a typed `approval pending` result instead of failing.

```php
use LinearJeph\Products\ApprovalPending;

foreach ($lj->cards->list()['results'] as $card) { echo $card['number_masked'], ' ', $card['balance'], "\n"; }
$lj->cards->get(7);
$lj->cards->transactions(7, limit: 20, offset: 0);
$res = $lj->cards->pay('/api/v1/<your-order-route>', ['sku' => '...'], 7);   // pay_with=ljcard, ljcard_id=7
if ($res instanceof ApprovalPending) { echo 'waiting for approval ', $res->approval; }
```

## LOF (Layers of Fintech)

Fintech security in one module: identifier tokens, masking, integer-kobo money, NUBAN checks and standard crypto (no dependencies, safe anywhere), plus a server-side client (API key scope `lof`, active LOF subscription). Raw BVN, NIN, phone, email and account numbers never need to leave your system: send `lofh1_` tokens. Keep the `ljk_` key on your server, never in a browser or mobile app.

```php
use LinearJeph\Lof\{Lof, Money, Nuban, Crypto};

$tok = Lof::tokenize('bvn', '222-1234-5678');            // lofh1_634bec07...
Lof::mask('phone', '08031234567');                        // +234803****567
Money::parse('12.30');                                    // int 1230; floats are rejected
Money::feeBps(10000, 150);                                // 150, half-up
Money::allocate(100, [1, 1, 1]);                          // [34, 33, 33]
Nuban::valid('058', '0123456785');                        // true

$hash = Crypto::hashPin('482913');                        // argon2id (bcrypt if the build has no argon2)
Crypto::verifyPin('482913', $hash);                       // constant time
Crypto::verifyWebhook($secret, $rawBody, $signatureHeader, time());   // t=<unix>,v1=<hmac-sha256 hex>, 300 s tolerance
$sealed = Crypto::seal($key32, 'secret', 'user-1');       // lofe1.<nonce>.<ct>, AES-256-GCM
Crypto::open($key32, $sealed, 'user-1');
```

PHP has no scrypt, so `hashPin` returns `password_hash()` output (`$argon2id$...`, or `$2y$...` bcrypt as a fallback). That differs from the `scrypt$N$r$p$salt$hash` string of the Go and Ruby SDKs and is verified by PHP only: keep one hash format per user database.

```php
$lj = new LinearJeph\Products\Client();                   // LJ_API_KEY, LJ_BASE_URL
$res = $lj->lof->assess([
    'event' => 'transfer', 'event_id' => 'evt-123', 'user_ref' => 'u_9',
    'identifiers' => [['kind' => 'bvn', 'token' => $tok]],
    'amount_kobo' => 250000, 'kyc_tier' => 1, 'channel' => 'app',
]);                                                       // $res['decision']: allow | step_up | review | deny
$lj->lof->outcome($res['assessment_id'], 'legit');
$lj->lof->check([['kind' => 'bvn', 'token' => $tok]], ['102.89.33.7']);
$lj->lof->report(['kind' => 'bvn', 'token' => $tok, 'category' => 'mule', 'description' => '...']);
$lj->lof->posture($manifest);                             // lof.manifest/1, never source code
$lj->lof->ledgerSnapshot(['as_of' => '2026-12-20', 'accounts' => $accounts, 'bank_balance_kobo' => 100, 'tolerance_kobo' => 0]);
$lj->lof->sweep(['from_ref' => 'settlement', 'to_ref' => 'sweep', 'amount_kobo' => 5000, 'at' => '...', 'reference' => 'r1']);
$lj->lof->policyGet(); $lj->lof->policyPut($policy); $lj->lof->overview();
```

Writes carry an `Idempotency-Key` (`assess` uses your `event_id`; every write method takes an optional key) and retry on 429, 5xx and network errors with backoff, so a repeat is never applied twice. A float in any `*_kobo` field is refused before it is sent.

### LOF v2: cases, screening, vault, audit, rules, webhooks

```php
$lj->lof->cases->list('open'); $lj->lof->cases->assign(7, 'officer@bank.ng');
$lj->lof->cases->note(7, 'called the customer');
$lj->lof->cases->resolve(7, 'confirmed_fraud', 'verified', reportToConsortium: true, category: 'mule');
$lj->lof->reports->str([7, 8], $narrative);               // DRAFT for your compliance officer; we never file
$lj->lof->reports->ctr('2026-12-01', '2026-12-20');
$csv = $lj->lof->reports->download(12, 'csv');
$lj->lof->screen('Ada Obi', 'person', dob: '1980-01-02', country: 'NG', threshold: 90);
$lj->lof->screenLists->create('staff', [['name' => 'A B']]);
$t = $lj->lof->vault->tokenize('bvn', $bvn);              // lofv_...; card numbers are refused before sending
$lj->lof->vault->detokenize($t['token'], 'dispute 123');  // needs the lof_vault key scope
$lj->lof->audit->append('staff:1', 'limit.change', 'acct:9', ['to' => 5000]);
$lj->lof->rules->create(['name' => 'big night transfer', 'when' => [...], 'then' => ['decision' => 'review']]);
$lj->lof->webhooks->create('https://hooks.bank.ng/lof', ['case.opened']);   // whsec_ secret shown once
WebhooksApi::verify($secret, $rawBody, $_SERVER['HTTP_LOF_SIGNATURE'] ?? '');
```

Check the audit chain yourself, without trusting the server: `AuditApi::verifyChain($lj->lof->audit->export())` returns `{ok, head_seq, head_hash, first_bad_seq}`; pass the anchor hash from the daily email as the second argument.

### Token, session and HTTP hardening helpers

All in `LinearJeph\Lof`, no dependencies (OpenSSL; `ext-sodium` for EdDSA).

```php
// JWT: the algorithms list is required, "none" is never accepted, key type must fit the algorithm
$claims = Jwt::verify($token, $keysOrJwks, ['algorithms' => ['ES256'], 'issuer' => $iss, 'audience' => 'api', 'max_age' => 3600, 'leeway' => 30]);
$jwt = Jwt::sign(['sub' => 'u1', 'exp' => time() + 900], $hmacSecret, 'HS256', ['kid' => 'k1']);   // also RS256, ES256, EdDSA

$cookie = Session::sign('user:42', $secret, 3600);        // HMAC + expiry; Session::verify() returns the value or null
header('Set-Cookie: ' . Session::cookie('__Host-sid', $cookie, ['max_age' => 3600]));   // Secure, HttpOnly, SameSite=Lax

$first = Refresh::issue($store);                          // $store implements RefreshStore (MemoryRefreshStore for tests)
$next  = Refresh::rotate($first['token'], $store);        // reusing $first throws RefreshReuseException and revokes the family

$csrf = Csrf::issue($sessionId, $secret);                 // HMAC-bound double submit; Csrf::verifyDoubleSubmit(...)
Nonce::check($nonceStore, $nonce, 300);                   // false on replay
$h = RequestSigning::sign('POST', '/internal/payout', $body, $secret);       // LOF-Signature: t=<unix>,v1=<hex>
RequestSigning::verify($secret, 'POST', '/internal/payout', $body, $headers, nonces: $nonceStore);

['headers' => $headers, 'nonce' => $nonce] = Headers::secure();               // nonce-based CSP, HSTS, nosniff, ...
Waf::inspect(['path' => $path, 'query' => $_GET, 'json' => $json]);           // score + findings, report-only by default
$target = Url::safeOutbound($userUrl);                    // SSRF guard: https, public addresses only; connect to $target['ip']
header('Location: ' . Url::safeRedirect($_GET['next'] ?? '', ['app.example.ng', '*.example.ng']));
```

### Request guards and the policy bundle

`Guard` combines the signed policy bundle (per-endpoint rules: IP/CIDR, country, ASN, Tor, datacenter, bot and AI-agent policy, rate, hours, body size, WAF, challenge, assess), bot classification and `lofc_` pass verification, WAF, CSRF, a rate limit, a body limit and a tarpit. It fails open by default (800 ms timeout, logged warning) and adds `LOF-Request-Id` and security headers to every answer. The challenge pass is read from the `LOF-Challenge-Token` header (`pass_header` option; `LOF-Pass` is a deprecated alias) or the `lof_pass` cookie. Decisions: `allow`, `challenge` (401 + `LOF-Challenge: required`), `block` (403), `rate_limited` (429 + `Retry-After`), `tarpit` (delay, then 403).

```php
$guard = new Guard($lj->lof, [
    'bundle_key' => getenv('LOF_BUNDLE_KEY'),             // lofbk_..., from $lj->lof->net->bundleKey() (shown once)
    'assess_routes' => ['/api/transfers' => 'transfer'],
    'waf' => 'block', 'tarpit' => true,
]);

// plain PHP
$r = $guard->handle(Guard::fromGlobals());
if (!$r['allow']) { $guard->send($r); }

// PSR-15 (Slim, Mezzio, ...): $app->add(new Psr15Middleware($guard, $responseFactoryCallable));
// Laravel: the service provider is auto-discovered; Route::middleware(\LinearJeph\Lof\Laravel\LofGuard::class)
```

The bundle is verified (`HMAC-SHA256(bundle_key, canonical JSON)`), cached 60 s with `If-None-Match`, and an older bundle never replaces a newer one. The bundle shape and evaluation follow the server firewall (`apps/api-core/lofwall/evaluate.py`) and pass `docs/lof/vectors-v2-firewall.json`: `allow` (not `allowlist`) entries `{kind, value, expires_at}`, ban `scope` `"app"` or `{routes: [ids]}`, `lockdown`, `vpatch`, `ai_agent_uas`, route `mode`/`money`; `**` matches zero or more segments. `Policy::decide($bundle, $request)` returns `{decision, rule, reason}`.

Also included: `Kobo` and the Laravel `KoboRule` / `KoboCast` (refuse floats for money), `Redact` (a Monolog processor that redacts BVN, phone, email, cards, keys and JWTs), and `Idempotency` for your own money endpoints (replay, 422 on a reused key, 409 while running).
