<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * Framework-neutral request guard. It combines, per request and in this order: body limit, the signed policy bundle
 * (bans, route rules, geo, Tor/datacenter, bot and AI-agent policy, rate, hours, WAF, challenge), bot classification
 * and pass verification on configured routes, WAF, CSRF, a global rate limit, and a LOF assess on money routes. It
 * adds security headers and a `LOF-Request-Id` to every answer and reports request events in bounded batches.
 *
 * It fails open by default: any error inside the guard (network, bad bundle, timeout of 800 ms) logs a warning and lets
 * the request through. Set `fail_open => false` to answer 503 instead.
 *
 *   $guard = new Guard($lj->lof, ['bundle_key' => getenv('LOF_BUNDLE_KEY'), 'assess_routes' => ['/api/transfers' => 'transfer']]);
 *   $r = $guard->handle(Guard::fromGlobals());
 *   if (!$r['allow']) { $guard->send($r); }      // sends status, headers, body and stops
 *
 * Options: bundle_key | bundle (BundleClient or verified array), fail_open (true), timeout_ms (800), logger
 * (fn(string $level, string $msg, array $ctx)), waf (off|report|block, default report), waf_threshold, max_body_bytes
 * (1 MiB), headers (Headers::secure options, or false), csrf {secret, session (fn(array $req): ?string), header, cookie,
 * except (globs)}, rate {limit, window, store (CounterStore)}, bot_routes (globs always classified), challenge_routes
 * (globs that need a pass), assess_routes (glob => event), assess_builder (fn(array $req, string $event): array),
 * review_action (allow|block), tarpit (bool), tarpit_ms (2000), report_events (true), country_header
 * (cf-ipcountry), pass_header (lof-challenge-token; lof-pass is read as a deprecated alias), pass_cookie (lof_pass), now (fn(): int).
 *
 * Result: allow (bool), decision (allow|challenge|block|rate_limited|tarpit), status, headers, body, request_id, rule,
 * reason, flags, delay_ms, csp_nonce.
 */
final class Guard
{
    private ?BundleClient $bundles = null;
    /** @var array<string,mixed>|null */
    private ?array $fixedBundle = null;
    /** @var list<array<string,mixed>> */
    private array $events = [];
    private bool $shutdownHooked = false;
    private ?CounterStore $counters = null;

    /** @param array<string,mixed> $opts */
    public function __construct(private readonly Api $lof, private readonly array $opts = [])
    {
        $b = $opts['bundle'] ?? null;
        if ($b instanceof BundleClient) {
            $this->bundles = $b;
        } elseif (is_array($b)) {
            $this->fixedBundle = $b;
        } elseif (isset($opts['bundle_key']) && is_string($opts['bundle_key']) && $opts['bundle_key'] !== '') {
            $this->bundles = new BundleClient($lof, $opts['bundle_key']);
        }
        $store = $opts['rate']['store'] ?? null;
        $this->counters = $store instanceof CounterStore ? $store : (isset($opts['rate']) ? new MemoryNonceStore() : null);
    }

    /** Builds the normalised request from PHP superglobals. @return array<string,mixed> */
    public static function fromGlobals(?string $ipHeader = null): array
    {
        $headers = [];
        foreach ($_SERVER as $k => $v) {
            if (is_string($v) && str_starts_with($k, 'HTTP_')) {
                $headers[strtolower(str_replace('_', '-', substr($k, 5)))] = $v;
            }
        }
        foreach (['CONTENT_TYPE' => 'content-type', 'CONTENT_LENGTH' => 'content-length'] as $k => $h) {
            if (isset($_SERVER[$k]) && is_string($_SERVER[$k])) {
                $headers[$h] = $_SERVER[$k];
            }
        }
        $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
        if ($ipHeader !== null && isset($headers[strtolower($ipHeader)])) {
            $ip = trim(explode(',', $headers[strtolower($ipHeader)])[0]);
        }
        return [
            'method' => (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'),
            'path' => (string) (parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH) ?: '/'),
            'query' => $_GET,
            'headers' => $headers,
            'ip' => $ip,
            'body' => (string) file_get_contents('php://input'),
        ];
    }

    /**
     * @param array<string,mixed> $req method, path, query (array), headers (name => value, any case), ip, body (string), account (?string), json (decoded body, optional)
     * @return array<string,mixed>
     */
    public function handle(array $req): array
    {
        $rid = 'lofreq_' . bin2hex(random_bytes(10));
        try {
            $secure = ($this->opts['headers'] ?? []) === false ? ['headers' => [], 'nonce' => ''] : Headers::secure((array) ($this->opts['headers'] ?? []));
        } catch (\Throwable $e) {
            $this->log('warning', 'lof guard headers option is invalid: ' . $e->getMessage(), []);
            $secure = ['headers' => [], 'nonce' => ''];
        }
        $base = ['request_id' => $rid, 'headers' => ['LOF-Request-Id' => $rid] + $secure['headers'], 'csp_nonce' => $secure['nonce']];
        $req = $this->normalize($req);
        try {
            $d = $this->decide($req, $rid);
        } catch (\Throwable $e) {
            $this->log('warning', 'lof guard error: ' . $e->getMessage(), ['request_id' => $rid]);
            if (($this->opts['fail_open'] ?? true) === false) {
                $d = ['decision' => 'block', 'status' => 503, 'rule' => 'guard_error', 'reason' => 'protection is unavailable', 'flags' => [], 'retry_after' => 5, 'delay_ms' => 0];
            } else {
                $d = ['decision' => 'allow', 'status' => 200, 'rule' => null, 'reason' => null, 'flags' => ['guard_error'], 'retry_after' => 0, 'delay_ms' => 0];
            }
        }
        $headers = $base['headers'];
        if (($d['decision'] ?? '') === 'challenge') {
            $headers['LOF-Challenge'] = 'required';
        }
        if (($d['retry_after'] ?? 0) > 0) {
            $headers['Retry-After'] = (string) $d['retry_after'];
        }
        foreach ($d['flags'] as $f) {
            if (str_starts_with($f, 'assess_')) {
                $headers['LOF-Decision'] = substr($f, 7);
            }
        }
        $allow = $d['decision'] === 'allow';
        $body = '';
        if (!$allow) {
            $headers['Content-Type'] = 'application/json';
            $headers += Headers::noStore();
            $code = ['challenge' => 'challenge_required', 'rate_limited' => 'rate_limited', 'block' => 'blocked', 'tarpit' => 'blocked'][$d['decision']] ?? 'blocked';
            $body = json_encode(['error' => ['code' => $code, 'message' => $d['status'] === 503 ? 'Protection is temporarily unavailable.' : 'Request not allowed.', 'request_id' => $rid]], JSON_UNESCAPED_SLASHES) ?: '{}';
        }
        $out = ['allow' => $allow, 'decision' => $d['decision'], 'status' => $d['status'], 'headers' => $headers, 'body' => $body,
            'request_id' => $rid, 'rule' => $d['rule'] ?? null, 'reason' => $d['reason'] ?? null, 'flags' => $d['flags'], 'delay_ms' => $d['delay_ms'] ?? 0, 'csp_nonce' => $secure['nonce']];
        $this->record($req, $out);
        return $out;
    }

    /** Sends a non-allow result (after the tarpit delay) and stops the script. @param array<string,mixed> $r @return never */
    public function send(array $r): never
    {
        if (($r['delay_ms'] ?? 0) > 0) {
            usleep((int) min(10000, $r['delay_ms']) * 1000);
        }
        if (!headers_sent()) {
            http_response_code((int) $r['status']);
            foreach ($r['headers'] as $k => $v) {
                header($k . ': ' . $v);
            }
        }
        echo $r['body'];
        exit;
    }

    /** Sends the queued request events now (also runs at shutdown). */
    public function flushEvents(): void
    {
        if ($this->events === []) {
            return;
        }
        $batch = array_splice($this->events, 0, 500);
        try {
            $client = $this->lof->client();
            $client->withOptions(((int) ($this->opts['timeout_ms'] ?? 800)) / 1000, 0, fn () => $this->lof->net->events($batch));
        } catch (\Throwable $e) {
            $this->log('warning', 'lof event report failed: ' . $e->getMessage(), []);
        }
    }

    // ---- decision -----------------------------------------------------------------------------------------------

    /**
     * @param array<string,mixed> $req normalised
     * @return array{decision:string,status:int,rule:?string,reason:?string,flags:list<string>,retry_after:int,delay_ms:int}
     */
    private function decide(array $req, string $rid): array
    {
        $flags = [];
        $deny = static fn (string $decision, int $status, string $rule, string $reason, int $retry = 0): array => ['decision' => $decision, 'status' => $status, 'rule' => $rule, 'reason' => $reason, 'flags' => [], 'retry_after' => $retry, 'delay_ms' => 0];

        // body limit (cheapest check first)
        $max = (int) ($this->opts['max_body_bytes'] ?? 1048576);
        $len = max(strlen($req['body']), (int) ($req['headers']['content-length'] ?? 0));
        if ($max > 0 && $len > $max) {
            return $deny('block', 413, 'body_limit', 'request body is too large');
        }

        $cache = [];
        $botVerdict = function () use (&$cache, $req): ?array {
            return $cache['bot'] ??= $this->classify($req);
        };
        $wafResult = function () use (&$cache, $req): array {
            return $cache['waf'] ??= Waf::inspect(['path' => $req['path'], 'query' => $req['query'], 'json' => $req['json']]);
        };
        $passed = function () use (&$cache, $req): bool {
            return $cache['pass'] ??= $this->passValid($req);
        };

        // 1. signed policy bundle
        $bundle = $this->bundles?->get() ?? $this->fixedBundle;
        $assess = null;
        if ($bundle !== null) {
            $store = $this->counters ?? ($this->counters = new MemoryNonceStore());
            $p = Policy::evaluate($bundle, [
                'method' => $req['method'], 'path' => $req['path'], 'ip' => $req['ip'], 'country' => $req['country'], 'asn' => $req['asn'],
                'account' => $req['account'], 'device' => $req['device'], 'user_agent' => $req['user_agent'], 'body_bytes' => $len,
                'now' => $this->now(),
                'bot' => \Closure::fromCallable($botVerdict), 'waf' => \Closure::fromCallable($wafResult), 'challenge_passed' => \Closure::fromCallable($passed),
                'rate' => static fn (string $k, int $limit, int $window): array => ['count' => $store->incr($k, $window), 'retry_after' => max(1, $store->ttl($k))],
            ]);
            $flags = $p['flags'];
            if ($p['action'] !== 'allow') {
                $v = $cache['bot'] ?? null;
                $tarpit = $p['action'] === 'block' && !empty($this->opts['tarpit']) && is_array($v) && ($v['verdict'] ?? '') === 'bot';
                return ['decision' => $tarpit ? 'tarpit' : $p['action'], 'status' => $p['status'], 'rule' => $p['rule'], 'reason' => $p['reason'], 'flags' => $flags, 'retry_after' => $p['retry_after'], 'delay_ms' => $tarpit ? (int) ($this->opts['tarpit_ms'] ?? 2000) : 0];
            }
            $assess = $p['assess_event'];
        }

        // 2. bot classify on configured routes, and pass verification on challenge routes
        if ($this->matches($this->opts['bot_routes'] ?? [], $req['path'])) {
            $v = $botVerdict();
            $verdict = is_array($v) ? (string) ($v['verdict'] ?? '') : '';
            if ($verdict === 'bot') {
                $tarpit = !empty($this->opts['tarpit']);
                return ['decision' => $tarpit ? 'tarpit' : 'block', 'status' => 403, 'rule' => 'bot', 'reason' => 'client classified as bot', 'flags' => $flags, 'retry_after' => 0, 'delay_ms' => $tarpit ? (int) ($this->opts['tarpit_ms'] ?? 2000) : 0];
            }
            if ($verdict === 'ai_agent' || $verdict === 'suspicious') {
                $flags[] = 'bot_' . $verdict;
            }
        }
        if ($this->matches($this->opts['challenge_routes'] ?? [], $req['path']) && !$passed()) {
            return ['decision' => 'challenge', 'status' => 401, 'rule' => 'challenge', 'reason' => 'a challenge pass is required', 'flags' => $flags, 'retry_after' => 0, 'delay_ms' => 0];
        }

        // 3. WAF (global mode; a route with its own waf rule was handled by the bundle)
        $mode = (string) ($this->opts['waf'] ?? 'report');
        if ($mode !== 'off') {
            $w = $wafResult();
            $vd = Waf::verdict($w, $mode, (int) ($this->opts['waf_threshold'] ?? Waf::DEFAULT_THRESHOLD));
            if ($vd === 'block') {
                return $deny('block', 403, 'waf', 'request looks like an attack');
            }
            if ($vd === 'report') {
                $flags[] = 'waf_report';
            }
        }

        // 4. CSRF on unsafe methods
        $csrf = $this->opts['csrf'] ?? null;
        if (is_array($csrf) && !Csrf::isSafeMethod($req['method']) && !$this->matches($csrf['except'] ?? [], $req['path'])) {
            $sid = isset($csrf['session']) && is_callable($csrf['session']) ? ($csrf['session'])($req) : null;
            $cookieName = (string) ($csrf['cookie'] ?? 'lof_csrf');
            $submitted = (string) ($req['headers'][strtolower((string) ($csrf['header'] ?? 'x-csrf-token'))] ?? '');
            $cookie = $this->cookie($req, $cookieName);
            if (!is_string($sid) || $sid === '' || !Csrf::verifyDoubleSubmit($sid, (string) ($csrf['secret'] ?? ''), $cookie, $submitted)) {
                return $deny('block', 403, 'csrf', 'missing or invalid csrf token');
            }
        }

        // 5. global rate limit
        $rate = $this->opts['rate'] ?? null;
        if (is_array($rate) && $this->counters !== null) {
            $limit = (int) ($rate['limit'] ?? 120);
            $window = max(1, (int) ($rate['window'] ?? 60));
            $key = 'lofrl:g:' . $req['ip'];
            if ($this->counters->incr($key, $window) > $limit) {
                return $deny('rate_limited', 429, 'rate', "over $limit requests in {$window}s", max(1, $this->counters->ttl($key)));
            }
        }

        // 6. assess on money routes (a network call, so last)
        if ($assess === null) {
            foreach ((array) ($this->opts['assess_routes'] ?? []) as $glob => $event) {
                if (Policy::globMatch((string) $glob, $req['path'])) {
                    $assess = (string) $event;
                    break;
                }
            }
        }
        if ($assess !== null) {
            $a = $this->assess($req, $assess, $rid);
            $dec = is_array($a) ? (string) ($a['decision'] ?? '') : '';
            if ($dec === 'deny') {
                return $deny('block', 403, 'assess', 'declined by risk policy');
            }
            if ($dec === 'step_up') {
                return $deny('challenge', 401, 'assess', 'step-up required');
            }
            if ($dec === 'review') {
                if (($this->opts['review_action'] ?? 'allow') === 'block') {
                    return $deny('block', 403, 'assess', 'held for review');
                }
                $flags[] = 'assess_review';
            }
        }
        return ['decision' => 'allow', 'status' => 200, 'rule' => null, 'reason' => null, 'flags' => $flags, 'retry_after' => 0, 'delay_ms' => 0];
    }

    /** @param array<string,mixed> $req @return array<string,mixed>|null */
    private function classify(array $req): ?array
    {
        $hdr = array_diff_key($req['headers'], array_flip(['cookie', 'authorization', 'proxy-authorization', 'x-api-key', 'x-csrf-token', 'lof-pass', 'lof-challenge-token']));
        $body = array_filter(['ip' => $req['ip'], 'user_agent' => $req['user_agent'], 'headers' => $hdr, 'path' => $req['path'], 'account_ref' => $req['account']], static fn ($v) => $v !== null && $v !== '');
        return $this->quick('/bot/classify', $body, null);
    }

    /** @param array<string,mixed> $req */
    private function passValid(array $req): bool
    {
        $token = (string) ($req['headers'][strtolower((string) ($this->opts['pass_header'] ?? 'lof-challenge-token'))] ?? '');
        if ($token === '') {
            $token = (string) ($req['headers']['lof-pass'] ?? ''); // deprecated alias
        }
        if ($token === '') {
            $token = $this->cookie($req, (string) ($this->opts['pass_cookie'] ?? 'lof_pass'));
        }
        if (!preg_match('/\Alofc_[A-Za-z0-9_.\-]{10,2048}\z/', $token)) {
            return false;
        }
        $r = $this->quick('/bot/verify', array_filter(['token' => $token, 'ip' => $req['ip'], 'user_agent' => $req['user_agent']], static fn ($v) => $v !== ''), null);
        return is_array($r) && ($r['valid'] ?? false) === true && !in_array($r['verdict'] ?? '', ['bot', 'ai_agent'], true);
    }

    /** @param array<string,mixed> $req @return array<string,mixed>|null */
    private function assess(array $req, string $event, string $rid): ?array
    {
        $builder = $this->opts['assess_builder'] ?? null;
        $body = is_callable($builder) ? $builder($req, $event) : [];
        $body = array_merge(['event' => $event, 'event_id' => $rid, 'ip' => $req['ip']], $req['account'] !== null ? ['user_ref' => $req['account']] : [], $body);
        Rest::rejectFloatMoney($body);
        return $this->quick('/assess', $body, (string) ($body['event_id'] ?? $rid));
    }

    /**
     * One short, unretried call; null on any failure (the caller fails open).
     *
     * @param array<string,mixed> $body
     * @return array<string,mixed>|null
     */
    private function quick(string $path, array $body, ?string $idem): ?array
    {
        try {
            $c = $this->lof->client();
            return $c->withOptions(((int) ($this->opts['timeout_ms'] ?? 800)) / 1000, 0, static fn () => $c->request('POST', Rest::BASE . $path, $body, null, ['Idempotency-Key' => $idem ?? 'lof-' . bin2hex(random_bytes(8))]));
        } catch (\Throwable $e) {
            $this->log('warning', "lof $path failed: " . $e->getMessage(), []);
            return null;
        }
    }

    // ---- helpers ------------------------------------------------------------------------------------------------

    /** @param array<string,mixed> $in @return array<string,mixed> */
    private function normalize(array $in): array
    {
        $h = [];
        foreach ((array) ($in['headers'] ?? []) as $k => $v) {
            $h[strtolower((string) $k)] = is_array($v) ? (string) ($v[0] ?? '') : (string) $v;
        }
        $body = (string) ($in['body'] ?? '');
        $json = $in['json'] ?? null;
        if ($json === null && $body !== '' && str_contains($h['content-type'] ?? '', 'json')) {
            $json = json_decode($body, true, 32);
        }
        $country = strtoupper((string) ($in['country'] ?? ($h[strtolower((string) ($this->opts['country_header'] ?? 'cf-ipcountry'))] ?? '')));
        return [
            'method' => strtoupper((string) ($in['method'] ?? 'GET')),
            'path' => (string) ($in['path'] ?? '/'),
            'query' => (array) ($in['query'] ?? []),
            'headers' => $h,
            'ip' => (string) ($in['ip'] ?? ''),
            'body' => $body,
            'json' => $json,
            'account' => isset($in['account']) && $in['account'] !== '' ? (string) $in['account'] : null,
            'user_agent' => (string) ($in['user_agent'] ?? ($h['user-agent'] ?? '')),
            'country' => preg_match('/\A[A-Z]{2}\z/', $country) ? $country : '',
            'asn' => isset($in['asn']) ? (int) $in['asn'] : null,
            'device' => isset($in['device']) ? (string) $in['device'] : null,
        ];
    }

    /** @param array<string,mixed> $req */
    private function cookie(array $req, string $name): string
    {
        foreach (explode(';', (string) ($req['headers']['cookie'] ?? '')) as $part) {
            $kv = explode('=', trim($part), 2);
            if (count($kv) === 2 && $kv[0] === $name) {
                return $kv[1];
            }
        }
        return '';
    }

    /** @param mixed $globs @param string $path */
    private function matches(mixed $globs, string $path): bool
    {
        foreach ((array) $globs as $g) {
            if (is_string($g) && Policy::globMatch($g, $path)) {
                return true;
            }
        }
        return false;
    }

    /** @param array<string,mixed> $req @param array<string,mixed> $res */
    private function record(array $req, array $res): void
    {
        if (!($this->opts['report_events'] ?? ($this->bundles !== null))) {
            return;
        }
        if (count($this->events) >= 1000) {
            array_shift($this->events);
        }
        $this->events[] = [
            'ip' => (string) ($req['ip'] ?? ''), 'path' => Policy::normalizePath((string) ($req['path'] ?? '/')), 'status' => (int) $res['status'],
            'ua' => substr((string) $req['user_agent'], 0, 200), 'at' => $this->now(),
        ];
        if (count($this->events) >= 50) {
            $this->flushEvents();
        } elseif (!$this->shutdownHooked) {
            $this->shutdownHooked = true;
            register_shutdown_function(fn () => $this->flushEvents());
        }
    }

    private function now(): int
    {
        $c = $this->opts['now'] ?? null;
        return is_callable($c) ? (int) $c() : time();
    }

    /** @param array<string,mixed> $ctx */
    private function log(string $level, string $msg, array $ctx): void
    {
        $l = $this->opts['logger'] ?? null;
        if (is_callable($l)) {
            $l($level, $msg, $ctx);
            return;
        }
        error_log('[linearjeph-lof] ' . $level . ': ' . $msg);
    }
}
