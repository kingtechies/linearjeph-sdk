<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * Local evaluator for the signed policy bundle (contract sections O, P and R). It is a port of the server firewall
 * (apps/api-core/lofwall/evaluate.py) and must give the same answer for every case in docs/lof/vectors-v2-firewall.json.
 *
 * decide(bundle, request) -> ['decision' => allow|challenge|block|rate_limited, 'rule' => ?string, 'reason' => string].
 * Evaluation order (first decisive step wins): route match; bans (unless allow-listed) then intel indicators;
 * maintenance lockdown; virtual patches; money kill switch; route rules: ip_deny, ip_allow, country_deny,
 * country_allow, asn_deny, block_tor, block_datacenter, ai_agents, bots, rate, hours, max_body_kb, waf,
 * require_challenge, assess_event. A route with `mode: report` never enforces (first violation is allow + `report:<code>`).
 *
 * decide() request fields: method, path (decoded, no query), ip, country, asn, ua, account_ref, device_token, ja3, ja4,
 * body_kb, at, bot_verdict, rate_ip_count, rate_account_count, waf_hit, challenge_passed. bot_verdict, rate_ip_count,
 * rate_account_count, waf_hit and challenge_passed may be callables, run only when a rule needs them (they receive the
 * matched route and its rules).
 *
 * evaluate() is the guard-facing wrapper: it takes the request fields the Guard builds (account, device, user_agent,
 * body_bytes, now, and the lazy hooks bot, waf, rate, challenge_passed) and returns
 * ['action', 'status', 'rule', 'reason', 'route', 'retry_after', 'flags', 'assess_event'].
 */
final class Policy
{
    private const STATUS = ['allow' => 200, 'challenge' => 401, 'block' => 403, 'rate_limited' => 429];

    /**
     * Guard-facing wrapper around decide().
     *
     * @param array<string,mixed> $bundle a verified bundle
     * @param array<string,mixed> $req
     * @return array{action:string,status:int,rule:?string,reason:?string,route:?string,retry_after:int,flags:list<string>,assess_event:?string}
     */
    public static function evaluate(array $bundle, array $req): array
    {
        $retry = 0;
        $window = 60;
        $hook = $req['rate'] ?? null;
        $count = static function (string $field, string $who) use (&$retry, &$window, $hook, $req): \Closure {
            return static function (?array $route, array $rules) use ($field, $who, &$retry, &$window, $hook, $req): int {
                $rate = (array) ($rules['rate'] ?? []);
                $limit = (int) ($rate[$field] ?? 0);
                if (!is_callable($hook) || $limit <= 0) {
                    return 0;
                }
                $window = max(1, (int) ($rate['window_s'] ?? 60));
                $id = substr(hash('sha256', (string) ($route['pattern'] ?? '') . '|' . implode(',', (array) ($route['methods'] ?? []))), 0, 12);
                $r = $hook("lofrl:$id:$who", $limit, $window);
                $retry = max(1, (int) ($r['retry_after'] ?? $window));
                return (int) ($r['count'] ?? 0);
            };
        };
        $account = (string) ($req['account'] ?? '');
        $request = [
            'method' => $req['method'] ?? 'GET', 'path' => self::normalizePath((string) ($req['path'] ?? '/')), 'ip' => $req['ip'] ?? '',
            'country' => $req['country'] ?? '', 'asn' => $req['asn'] ?? null, 'ua' => $req['user_agent'] ?? '',
            'account_ref' => $account, 'device_token' => $req['device'] ?? '', 'ja3' => $req['ja3'] ?? '', 'ja4' => $req['ja4'] ?? '',
            'body_kb' => isset($req['body_bytes']) ? intdiv((int) $req['body_bytes'] + 1023, 1024) : null,
            'at' => (int) ($req['now'] ?? time()),
            'bot_verdict' => static function () use ($req): ?string {
                $v = self::lazy($req['bot'] ?? null);
                return is_array($v) && ($v['verdict'] ?? '') !== '' ? (string) $v['verdict'] : null;
            },
            'rate_ip_count' => $count('per_ip', 'ip:' . (string) ($req['ip'] ?? '')),
            'rate_account_count' => $count('per_account', 'acct:' . $account),
            'waf_hit' => static function (?array $route, array $rules) use ($req): ?string {
                $w = self::lazy($req['waf'] ?? null);
                $mode = (string) ($rules['waf'] ?? 'off');
                return is_array($w) && isset($w['score']) && Waf::verdict($w, $mode) !== 'allow' ? 'waf' : null;
            },
            'challenge_passed' => static fn (): bool => (bool) self::lazy($req['challenge_passed'] ?? false),
        ];
        if (!isset($bundle['allow']) && isset($bundle['allowlist'])) {
            $bundle['allow'] = array_map(static fn ($v) => ['kind' => 'cidr', 'value' => (string) $v], self::strings($bundle['allowlist']));
        }
        $d = self::decide($bundle, $request);
        $route = self::matchRoute((array) ($bundle['routes'] ?? []), strtoupper((string) $request['method']), $request['path']);
        $flags = [];
        $rule = $d['rule'];
        $reason = $d['reason'];
        if ($d['decision'] === 'allow' && is_string($reason) && str_starts_with($reason, 'report:')) {
            $flags[] = str_replace(':', '_', $reason);
        }
        if ($d['decision'] === 'allow' && $d['rule'] !== null && str_starts_with((string) $d['rule'], 'ban:')) {
            $flags[] = 'ban_review';
        }
        if (is_string($rule)) {
            $rule = str_starts_with($rule, 'ban:') || $rule === 'indicator' ? 'ban' : (preg_replace('/\Aroute:[^.]*\./', '', $rule) ?? $rule);
        }
        $assess = is_string($reason) && str_starts_with($reason, 'assess:') ? substr($reason, 7) : null;
        return [
            'action' => $d['decision'], 'status' => self::STATUS[$d['decision']], 'rule' => $d['decision'] === 'allow' ? null : $rule,
            'reason' => $d['decision'] === 'allow' ? null : $reason, 'route' => $route['pattern'] ?? null,
            'retry_after' => $d['decision'] === 'rate_limited' ? $retry : 0, 'flags' => $flags, 'assess_event' => $assess,
        ];
    }

    /**
     * The reference evaluation. @param array<string,mixed> $bundle @param array<string,mixed> $request
     * @return array{decision:string,rule:?string,reason:string}
     */
    public static function decide(array $bundle, array $request): array
    {
        $r = self::norm($request);
        $at = $r['at'];
        $route = self::matchRoute((array) ($bundle['routes'] ?? []), $r['method'], $r['path']);
        $allowed = self::allowListed((array) ($bundle['allow'] ?? []), $r);
        $intel = (array) ($bundle['intel'] ?? []);
        $lock = (array) ($bundle['lockdown'] ?? []);
        $notes = [];

        // 2. bans, then threat-intel indicators
        if (!$allowed) {
            foreach ((array) ($bundle['bans'] ?? []) as $b) {
                if (!is_array($b) || self::expired($b, $at)) {
                    continue;
                }
                $scope = self::banScope($b['scope'] ?? null);
                if ($scope !== [] && ($route === null || !in_array($route['id'] ?? null, $scope, true))) {
                    continue;
                }
                if (!self::entryMatches((string) ($b['kind'] ?? ''), $b['value'] ?? null, $r)) {
                    continue;
                }
                $rule = 'ban:' . self::str($b['id'] ?? null);
                $action = $b['action'] ?? 'block';
                if ($action === 'block') {
                    return self::d('block', $rule, 'ban_block');
                }
                if ($action === 'challenge') {
                    return self::d('challenge', $rule, 'ban_challenge');
                }
                if ($action === 'step_up') {
                    return self::d('challenge', $rule, 'ban_step_up');
                }
                if ($action === 'review') {
                    $notes[] = [$rule, 'ban_review'];
                }
            }
            foreach ((array) ($intel['indicators'] ?? []) as $ind) {
                if (is_array($ind) && in_array($ind['type'] ?? null, ['ip', 'cidr'], true) && !self::expired($ind, $at)
                    && self::entryMatches((string) $ind['type'], $ind['value'] ?? null, $r)) {
                    return self::d('block', 'indicator', 'indicator');
                }
            }
        }

        // 3. maintenance lockdown
        $maint = (array) ($lock['maintenance'] ?? []);
        if (!empty($maint['active']) && !$allowed) {
            $passPath = false;
            foreach ((array) ($maint['allow_paths'] ?? []) as $p) {
                if (self::globMatch((string) $p, $r['path'])) {
                    $passPath = true;
                    break;
                }
            }
            if (!self::ipIn($r['ip'], (array) ($maint['allow_ips'] ?? [])) && !$passPath) {
                return self::d('block', 'lockdown.maintenance', 'maintenance');
            }
        }

        // 4. virtual patches
        $vp = (array) ($bundle['vpatch'] ?? []);
        if (in_array($vp['mode'] ?? null, ['report', 'block'], true)) {
            foreach ((array) ($vp['rules'] ?? []) as $v) {
                if (!is_array($v)) {
                    continue;
                }
                $vm = array_map('strtoupper', self::strings($v['methods'] ?? []));
                if ($vm !== [] && !in_array($r['method'], $vm, true)) {
                    continue;
                }
                if (self::globMatch((string) ($v['path'] ?? ''), $r['path'])) {
                    if ($vp['mode'] === 'block') {
                        return self::d('block', 'vpatch:' . self::str($v['id'] ?? null), 'vpatch');
                    }
                    $notes[] = ['vpatch:' . self::str($v['id'] ?? null), 'report:vpatch'];
                    break;
                }
            }
        }

        if ($route === null) {
            return self::finish($notes, null, null);
        }
        $rid = self::str($route['id'] ?? null);

        // 5. money kill switch
        if (!empty($route['money']) && !empty(((array) ($lock['money'] ?? []))['active'])) {
            return self::d('block', 'lockdown.money', 'money_locked');
        }

        // 6. route rules
        $rules = (array) ($route['rules'] ?? []);
        $report = ($route['mode'] ?? null) === 'report';
        $res = null;
        $fail = static function (string $key, string $code, string $decision = 'block') use (&$notes, $report, $rid): ?array {
            if ($report) {
                $notes[] = ["route:$rid.$key", "report:$code"];
                return null;
            }
            return self::d($decision, "route:$rid.$key", $code);
        };
        $ip = $r['ip'];
        if (!empty($rules['ip_deny']) && self::ipIn($ip, (array) $rules['ip_deny'])) {
            $res = $fail('ip_deny', 'ip_deny');
        }
        if ($res === null && !empty($rules['ip_allow']) && !self::ipIn($ip, (array) $rules['ip_allow'])) {
            $res = $fail('ip_allow', 'ip_not_allowed');
        }
        if ($res === null && !empty($rules['country_deny']) && $r['country'] !== '' && in_array($r['country'], array_map('strtoupper', self::strings($rules['country_deny'])), true)) {
            $res = $fail('country_deny', 'country_deny');
        }
        if ($res === null && !empty($rules['country_allow']) && !in_array($r['country'], array_map('strtoupper', self::strings($rules['country_allow'])), true)) {
            $res = $fail('country_allow', 'country_not_allowed');
        }
        if ($res === null && !empty($rules['asn_deny']) && $r['asn'] !== null && in_array($r['asn'], array_map('intval', (array) $rules['asn_deny']), true)) {
            $res = $fail('asn_deny', 'asn_deny');
        }
        if ($res === null && !empty($rules['block_tor']) && self::ipIn($ip, self::cidrs($intel['tor_cidrs'] ?? []))) {
            $res = $fail('block_tor', 'tor');
        }
        if ($res === null && !empty($rules['block_datacenter']) && self::ipIn($ip, self::cidrs($intel['datacenter_cidrs_compact'] ?? []))) {
            $res = $fail('block_datacenter', 'datacenter');
        }

        $verdict = null;
        if ($res === null && (!empty($rules['ai_agents']) || !empty($rules['bots']))) {
            $verdict = self::lazy($r['bot_verdict'], $route, $rules);
            $verdict = $verdict === null || $verdict === '' ? null : (string) $verdict;
            if ($verdict === null && $r['ua'] !== '') {
                $ual = self::lower($r['ua']);
                foreach (self::strings($bundle['ai_agent_uas'] ?? []) as $sig) {
                    if (str_contains($ual, self::lower($sig))) {
                        $verdict = 'ai_agent';
                        break;
                    }
                }
            }
        }
        if ($res === null && $verdict === 'ai_agent') {
            $pol = $rules['ai_agents'] ?? null;
            if ($pol === 'block') {
                $res = $fail('ai_agents', 'ai_agent_block');
            } elseif ($pol === 'challenge') {
                $res = $fail('ai_agents', 'ai_agent_challenge', 'challenge');
            }
        }
        if ($res === null) {
            $bd = self::botDecision((string) ($rules['bots'] ?? ''), $verdict);
            if ($bd !== null) {
                $res = $fail('bots', $bd[1], $bd[0]);
            }
        }

        $rate = (array) ($rules['rate'] ?? []);
        if ($res === null && !empty($rate['per_ip']) && (int) self::lazy($r['rate_ip'], $route, $rules) > (int) $rate['per_ip']) {
            $res = $fail('rate', 'rate_ip', 'rate_limited');
        }
        if ($res === null && !empty($rate['per_account']) && $r['account_ref'] !== '' && (int) self::lazy($r['rate_account'], $route, $rules) > (int) $rate['per_account']) {
            $res = $fail('rate', 'rate_account', 'rate_limited');
        }
        if ($res === null && !empty($rules['hours']) && !self::inHours((array) $rules['hours'], $at)) {
            $res = $fail('hours', 'outside_hours');
        }
        if ($res === null && array_key_exists('max_body_kb', $rules) && $rules['max_body_kb'] !== null && $r['body_kb'] !== null && $r['body_kb'] > (int) $rules['max_body_kb']) {
            $res = $fail('max_body_kb', 'body_too_large');
        }
        if ($res === null && in_array($rules['waf'] ?? null, ['report', 'block'], true) && self::lazy($r['waf_hit'], $route, $rules)) {
            if ($rules['waf'] === 'block') {
                $res = $fail('waf', 'waf_block');
            } else {
                $notes[] = ["route:$rid.waf", 'report:waf'];
            }
        }
        if ($res === null && !empty($rules['require_challenge']) && !self::lazy($r['challenge_passed'], $route, $rules)) {
            $res = $fail('require_challenge', 'challenge_required', 'challenge');
        }
        if ($res !== null) {
            return $res;
        }
        $ae = $rules['assess_event'] ?? null;
        return self::finish($notes, $route, is_string($ae) && $ae !== '' ? $ae : null);
    }

    /**
     * What a request needs before evaluate() can finish, so the guard only pays for the lookups a route uses:
     * any of 'bot', 'waf', 'rate', 'challenge'.
     *
     * @param array<string,mixed> $bundle
     * @return list<string>
     */
    public static function needs(array $bundle, string $method, string $path): array
    {
        $r = self::matchRoute((array) ($bundle['routes'] ?? []), strtoupper($method), self::normalizePath($path));
        if ($r === null) {
            return [];
        }
        $rules = (array) ($r['rules'] ?? []);
        $n = [];
        if (!empty($rules['ai_agents']) || !empty($rules['bots'])) {
            $n[] = 'bot';
        }
        if (!empty($rules['rate'])) {
            $n[] = 'rate';
        }
        if (in_array($rules['waf'] ?? 'off', ['report', 'block'], true)) {
            $n[] = 'waf';
        }
        if (!empty($rules['require_challenge'])) {
            $n[] = 'challenge';
        }
        return $n;
    }

    /**
     * First route in order whose pattern and methods match (see globMatch()).
     *
     * @param list<array<string,mixed>> $routes
     * @return array<string,mixed>|null
     */
    public static function matchRoute(array $routes, string $method, string $path): ?array
    {
        foreach ($routes as $r) {
            if (!is_array($r) || !isset($r['pattern']) || !is_string($r['pattern'])) {
                continue;
            }
            $ms = array_map('strtoupper', self::strings($r['methods'] ?? []));
            if ($ms !== [] && !in_array(strtoupper($method), $ms, true)) {
                continue;
            }
            if (self::globMatch($r['pattern'], $path)) {
                return $r;
            }
        }
        return null;
    }

    /**
     * `*` is exactly one path segment, `**` (last segment only) is the rest of the path, zero or more segments. Empty
     * and `.` segments are ignored, `..` is resolved in the request path (percent-decoded once first), `*` inside a segment (`*.png`) matches within that segment,
     * matching is case-insensitive.
     */
    public static function globMatch(string $pattern, string $path): bool
    {
        $ps = array_map([self::class, 'lower'], self::splitPath($pattern, false));
        $xs = array_map([self::class, 'lower'], self::splitPath(rawurldecode($path), true));
        $n = count($ps);
        foreach ($ps as $i => $p) {
            if ($p === '**') {
                return $i === $n - 1;
            }
            if ($i >= count($xs)) {
                return false;
            }
            if ($p === '*' || $p === $xs[$i]) {
                continue;
            }
            // `*` inside a segment (`*.png`) matches within that one segment only
            if (!str_contains($p, '*') || preg_match('#\A' . str_replace('\*', '[^/]*', preg_quote($p, '#')) . '\z#su', $xs[$i]) !== 1) {
                return false;
            }
        }
        return count($xs) === $n;
    }

    /** Case-insensitive match where `*` is any run of characters (user-agent bans); no `*` means exact. */
    public static function wildMatch(string $pattern, string $text): bool
    {
        $p = self::lower($pattern);
        $t = self::lower($text);
        if (!str_contains($p, '*')) {
            return $p === $t;
        }
        $parts = explode('*', $p);
        $first = $parts[0];
        if (!str_starts_with($t, $first)) {
            return false;
        }
        $pos = strlen($first);
        for ($i = 1; $i < count($parts) - 1; $i++) {
            $idx = $parts[$i] === '' ? $pos : strpos($t, $parts[$i], $pos);
            if ($idx === false) {
                return false;
            }
            $pos = $idx + strlen($parts[$i]);
        }
        $last = $parts[count($parts) - 1];
        return str_ends_with($t, $last) && strlen($t) - strlen($last) >= $pos;
    }

    /** Lower-cases ASCII, Latin-1, Greek and Cyrillic (mbstring is optional, so this does not depend on it). */
    public static function lower(string $s): string
    {
        if (function_exists('mb_strtolower')) {
            return mb_strtolower($s, 'UTF-8');
        }
        $s = strtolower($s);
        if (!preg_match('/[^\x00-\x7f]/', $s)) {
            return $s;
        }
        return preg_replace_callback('/[\x{00C0}-\x{00DE}\x{0391}-\x{03A9}\x{0400}-\x{042F}]/u', static function (array $m): string {
            $c = ((ord($m[0][0]) & 0x1f) << 6) | (ord($m[0][1]) & 0x3f);
            if ($c >= 0xC0 && $c <= 0xDE) {
                $c = $c === 0xD7 ? $c : $c + 32;
            } elseif ($c >= 0x391) {
                $c = $c <= 0x3A9 ? $c + 32 : ($c >= 0x410 ? $c + 32 : $c + 80);
            }
            return chr(0xC0 | ($c >> 6)) . chr(0x80 | ($c & 0x3f));
        }, $s) ?? $s;
    }

    /** @return list<string> */
    private static function splitPath(string $path, bool $resolve): array
    {
        foreach (['?', '#'] as $ch) {
            $path = explode($ch, $path, 2)[0];
        }
        $out = [];
        foreach (explode('/', $path) as $seg) {
            if ($seg === '' || $seg === '.') {
                continue;
            }
            if ($seg === '..' && $resolve) {
                array_pop($out);
                continue;
            }
            $out[] = $seg;
        }
        return $out;
    }

    /** Percent-decodes once, folds backslashes, collapses slashes and resolves `.` and `..`, so encoded tricks cannot dodge a route. */
    public static function normalizePath(string $path): string
    {
        $path = explode('?', explode('#', $path, 2)[0], 2)[0];
        $path = str_replace('\\', '/', rawurldecode($path));
        return '/' . implode('/', self::splitPath($path, true));
    }

    // ---- pieces -------------------------------------------------------------------------------------------------

    /** @return array{decision:string,rule:?string,reason:string} */
    private static function d(string $decision, ?string $rule, string $reason): array
    {
        return ['decision' => $decision, 'rule' => $rule, 'reason' => $reason];
    }

    /** @param list<array{0:string,1:string}> $notes */
    private static function finish(array $notes, ?array $route, ?string $assess): array
    {
        if ($notes !== []) {
            return self::d('allow', $notes[0][0], $notes[0][1]);
        }
        if ($route === null) {
            return self::d('allow', null, 'no_route');
        }
        if ($assess !== null) {
            return self::d('allow', 'route:' . self::str($route['id'] ?? null), 'assess:' . $assess);
        }
        return self::d('allow', 'route:' . self::str($route['id'] ?? null), 'ok');
    }

    private static function str(mixed $v): string
    {
        return $v === null ? 'None' : (is_bool($v) ? ($v ? 'True' : 'False') : (string) $v);
    }

    private static function intOrNull(mixed $v): ?int
    {
        if ($v === null || is_bool($v)) {
            return null;
        }
        if (is_int($v)) {
            return $v;
        }
        if (is_float($v)) {
            return is_finite($v) ? (int) $v : null;
        }
        if (is_string($v) && preg_match('/\A\s*[+-]?\d+\s*\z/', $v)) {
            return (int) trim($v);
        }
        return null;
    }

    /** @param array<string,mixed> $req @return array<string,mixed> */
    private static function norm(array $req): array
    {
        $s = static fn (string $k): string => isset($req[$k]) && $req[$k] !== false && $req[$k] !== '' && $req[$k] !== 0 && $req[$k] !== [] ? (string) $req[$k] : '';
        $ip = Cidr::pack((string) ($req['ip'] ?? ''));
        return [
            'method' => strtoupper($s('method') ?: 'GET'),
            'path' => $s('path') ?: '/',
            'ip' => $ip,
            'country' => strtoupper($s('country')),
            'asn' => self::intOrNull($req['asn'] ?? null),
            'ua' => $s('ua'),
            'account_ref' => $s('account_ref'),
            'device_token' => $s('device_token'),
            'ja3' => self::lower($s('ja3')),
            'ja4' => self::lower($s('ja4')),
            'body_kb' => self::intOrNull($req['body_kb'] ?? null),
            'at' => self::intOrNull($req['at'] ?? null) ?? 0,
            'bot_verdict' => $req['bot_verdict'] ?? null,
            'rate_ip' => $req['rate_ip_count'] ?? 0,
            'rate_account' => $req['rate_account_count'] ?? 0,
            'waf_hit' => $req['waf_hit'] ?? null,
            'challenge_passed' => $req['challenge_passed'] ?? false,
        ];
    }

    /** @param list<mixed> $entries @param string|null $ip packed address */
    private static function ipIn(?string $ip, array $entries): bool
    {
        if ($ip === null || $entries === []) {
            return false;
        }
        $text = inet_ntop($ip);
        foreach ($entries as $e) {
            if (is_scalar($e) && Cidr::contains(trim((string) $e), (string) $text)) {
                return true;
            }
        }
        return false;
    }

    /** @param array<string,mixed> $r */
    private static function entryMatches(string $kind, mixed $value, array $r): bool
    {
        $v = $value === null ? '' : (string) $value;
        switch ($kind) {
            case 'ip':
                $p = Cidr::pack($v);
                return $p !== null && $r['ip'] !== null && $p === $r['ip'];
            case 'cidr':
                return self::ipIn($r['ip'], [$v]);
            case 'country':
                return $r['country'] !== '' && strtoupper($v) === $r['country'];
            case 'asn':
                $n = strtoupper($v);
                $n = str_starts_with($n, 'AS') ? substr($n, 2) : $n;
                return $r['asn'] !== null && preg_match('/\A\d+\z/', $n) === 1 && (int) $n === $r['asn'];
            case 'device':
                return $r['device_token'] !== '' && $v === $r['device_token'];
            case 'account':
                return $r['account_ref'] !== '' && $v === $r['account_ref'];
            case 'user_agent':
                return $r['ua'] !== '' && self::wildMatch($v, $r['ua']);
            case 'ja3':
                return $r['ja3'] !== '' && self::lower($v) === $r['ja3'];
            case 'ja4':
                return $r['ja4'] !== '' && self::lower($v) === $r['ja4'];
        }
        return false;
    }

    /** Bundle scope is "app" (whole app) or {"routes": [ids]}; a bare id list is accepted too. @return list<mixed> */
    private static function banScope(mixed $scope): array
    {
        if (is_array($scope)) {
            return array_is_list($scope) ? $scope : array_values((array) ($scope['routes'] ?? []));
        }
        return [];
    }

    /** @param array<string,mixed> $entry */
    private static function expired(array $entry, int $at): bool
    {
        $exp = $entry['expires_at'] ?? null;
        return $exp !== null && $at >= (int) $exp;
    }

    /** @param list<mixed> $allow @param array<string,mixed> $r */
    private static function allowListed(array $allow, array $r): bool
    {
        foreach ($allow as $a) {
            if (is_array($a) && self::entryMatches((string) ($a['kind'] ?? ''), $a['value'] ?? null, $r) && !self::expired($a, $r['at'])) {
                return true;
            }
        }
        return false;
    }

    /** @return array{0:string,1:string}|null */
    private static function botDecision(string $policy, ?string $verdict): ?array
    {
        if ($policy === '' || $policy === 'allow' || !in_array($verdict, ['bot', 'suspicious', 'verified_bot'], true)) {
            return null;
        }
        if ($policy === 'allow_verified') {
            if ($verdict === 'bot') {
                return ['block', 'bot_block'];
            }
            if ($verdict === 'suspicious') {
                return ['challenge', 'bot_challenge'];
            }
        } elseif ($policy === 'challenge') {
            if ($verdict === 'bot' || $verdict === 'suspicious') {
                return ['challenge', 'bot_challenge'];
            }
        } elseif ($policy === 'block') {
            return ['block', 'bot_block'];
        }
        return null;
    }

    /** @param array<string,mixed> $hours */
    private static function inHours(array $hours, int $at): bool
    {
        $windows = (array) ($hours['allow'] ?? []);
        if ($windows === []) {
            return true;
        }
        try {
            $tz = new \DateTimeZone((string) (($hours['tz'] ?? '') ?: 'UTC'));
        } catch (\Exception) {
            $tz = new \DateTimeZone('UTC');
        }
        $dt = (new \DateTimeImmutable('@' . $at))->setTimezone($tz);
        $cur = (int) $dt->format('G') * 60 + (int) $dt->format('i');
        foreach ($windows as $w) {
            if (!is_array($w) || count($w) < 2) {
                continue;
            }
            $s = self::hm((string) $w[0]);
            $e = self::hm((string) $w[1]);
            if ($s === $e || ($s < $e && $s <= $cur && $cur < $e) || ($s > $e && ($cur >= $s || $cur < $e))) {
                return true;
            }
        }
        return false;
    }

    private static function hm(string $t): int
    {
        $p = explode(':', $t, 2);
        return (int) $p[0] * 60 + (int) ($p[1] ?? 0);
    }

    /** @return list<string> */
    private static function strings(mixed $v): array
    {
        return is_array($v) ? array_values(array_map('strval', array_filter($v, static fn ($x) => is_scalar($x)))) : [];
    }

    /** @return list<string> a list of CIDRs, or one string separated by commas, spaces or newlines */
    private static function cidrs(mixed $v): array
    {
        if (is_string($v)) {
            return array_values(array_filter(preg_split('/[\s,]+/', $v) ?: [], static fn ($x) => $x !== ''));
        }
        return self::strings($v);
    }

    private static function lazy(mixed $v, ?array $route = null, array $rules = []): mixed
    {
        return $v instanceof \Closure ? $v($route, $rules) : $v;
    }
}
