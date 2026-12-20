<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * Outbound-request (SSRF) and redirect (open redirect) guards.
 *
 *   $t = Url::safeOutbound($userSuppliedUrl);        // throws LofException for anything not public https
 *   // connect to $t['ip'] and send Host: $t['host'] (pin the address you checked: it stops DNS rebinding)
 *   header('Location: ' . Url::safeRedirect($_GET['next'] ?? '', ['app.example.ng', '*.example.ng']));
 */
final class Url
{
    /** @var list<string> */
    private const BLOCKED_V4 = [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24',
        '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24',
        '224.0.0.0/4', '240.0.0.0/4',
    ];
    /** @var list<string> */
    private const BLOCKED_V6 = [
        '::/128', '::1/128', '64:ff9b:1::/48', '100::/64', '2001::/23', '2001:db8::/32', '2002::/16', 'fc00::/7', 'fe80::/10',
        'fec0::/10', 'ff00::/8',
    ];

    /** Whether $ip is a public, globally routable address (IPv4-mapped and NAT64 forms are judged by the IPv4 inside). */
    public static function isPublicIp(string $ip): bool
    {
        $p = Cidr::pack($ip);
        if ($p === null) {
            return false;
        }
        if (strlen($p) === 16 && Cidr::contains('64:ff9b::/96', $ip)) {
            return self::isPublicIp(inet_ntop(substr($p, 12)) ?: '');
        }
        $norm = (string) inet_ntop($p);
        return !Cidr::containsAny(strlen($p) === 4 ? self::BLOCKED_V4 : self::BLOCKED_V6, $norm);
    }

    /**
     * Validates a URL your server is about to fetch. Refuses: non-listed schemes (default https only), userinfo,
     * ports outside the list, localhost and internal names, IP literals in odd forms (decimal, octal, hex), and any
     * host that resolves to a private, loopback, link-local, metadata or otherwise reserved address (every resolved
     * address must be public).
     *
     * Options: schemes (default ['https']), ports (default null = any), resolver (fn(string $host): list<string> of IPs,
     * for tests and custom DNS), allow_hosts (exact hosts that skip the name checks but never the address checks).
     *
     * @param array<string,mixed> $opts
     * @return array{url:string,scheme:string,host:string,port:int,ip:string,ips:list<string>}
     * @throws LofException
     */
    public static function safeOutbound(string $url, array $opts = []): array
    {
        if ($url === '' || strlen($url) > 2048 || preg_match('/[\x00-\x20\x7f\\\\]/', $url)) {
            throw new LofException('url is empty, too long or has forbidden characters');
        }
        $u = parse_url($url);
        if ($u === false || !isset($u['scheme'], $u['host'])) {
            throw new LofException('url is not absolute');
        }
        $scheme = strtolower($u['scheme']);
        if (!in_array($scheme, (array) ($opts['schemes'] ?? ['https']), true)) {
            throw new LofException('url scheme is not allowed');
        }
        if (isset($u['user']) || isset($u['pass'])) {
            throw new LofException('url must not carry credentials');
        }
        $port = (int) ($u['port'] ?? ($scheme === 'https' ? 443 : 80));
        $ports = $opts['ports'] ?? null;
        if (is_array($ports) && !in_array($port, $ports, true)) {
            throw new LofException('url port is not allowed');
        }
        $host = strtolower(rtrim($u['host'], '.'));
        $bare = trim($host, '[]');
        if ($host === '') {
            throw new LofException('url has no host');
        }
        $literal = Cidr::pack($bare) !== null && (str_contains($bare, ':') || preg_match('/\A\d{1,3}(\.\d{1,3}){3}\z/', $bare));
        if ($literal) {
            $ips = [$bare];
        } else {
            if (preg_match('/(\A|\.)(0x[0-9a-f]*|\d+)\z/i', $bare) || str_contains($bare, ':')) {
                throw new LofException('host looks like an IP address in a non-standard form');
            }
            if (!preg_match('/\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\z/', $bare)) {
                $ascii = function_exists('idn_to_ascii') ? idn_to_ascii($bare, IDNA_NONTRANSITIONAL_TO_ASCII, INTL_IDNA_VARIANT_UTS46) : false;
                if (!is_string($ascii) || $ascii === '') {
                    throw new LofException('host name is not valid');
                }
                $bare = strtolower($ascii);
            }
            $allowed = in_array($bare, (array) ($opts['allow_hosts'] ?? []), true);
            if (!$allowed && (!str_contains($bare, '.') || $bare === 'localhost' || preg_match('/\.(localhost|local|internal|localdomain|lan|home|corp|intranet)\z/', $bare))) {
                throw new LofException('host is an internal name');
            }
            $resolver = $opts['resolver'] ?? [self::class, 'resolve'];
            $ips = array_values(array_unique(array_map('strval', $resolver($bare))));
            if ($ips === []) {
                throw new LofException('host does not resolve');
            }
        }
        foreach ($ips as $ip) {
            if (!self::isPublicIp($ip)) {
                throw new LofException('host resolves to a non-public address');
            }
        }
        $path = ($u['path'] ?? '') === '' ? '/' : $u['path'];
        $norm = $scheme . '://' . ($literal && str_contains($bare, ':') ? "[$bare]" : $bare)
            . (isset($u['port']) ? ':' . $port : '') . $path . (isset($u['query']) ? '?' . $u['query'] : '');
        return ['url' => $norm, 'scheme' => $scheme, 'host' => $bare, 'port' => $port, 'ip' => $ips[0], 'ips' => $ips];
    }

    /**
     * Returns $target when it is safe to redirect to, otherwise $default. Safe means a same-site absolute path
     * (`/orders`, never `//host` or `/\host`), or an http(s) URL whose host is in $allowedHosts (exact, or `*.example.ng`
     * for subdomains). Control characters, backslashes and credentials in the URL are never safe.
     *
     * @param list<string> $allowedHosts
     */
    public static function safeRedirect(string $target, array $allowedHosts, string $default = '/'): string
    {
        $t = trim($target);
        if ($t === '' || strlen($t) > 2048 || preg_match('/[\x00-\x20\x7f\\\\]/', $t) || str_contains(rawurldecode($t), "\\")) {
            return $default;
        }
        if ($t[0] === '/') {
            return (isset($t[1]) && ($t[1] === '/' || $t[1] === '\\')) ? $default : $t;
        }
        $u = parse_url($t);
        if ($u === false || !isset($u['scheme'], $u['host']) || isset($u['user']) || isset($u['pass'])) {
            return $default;
        }
        if (!in_array(strtolower($u['scheme']), ['http', 'https'], true)) {
            return $default;
        }
        $host = strtolower(rtrim($u['host'], '.'));
        foreach ($allowedHosts as $a) {
            $a = strtolower(trim($a));
            if ($a === $host || (str_starts_with($a, '*.') && strlen($host) > strlen($a) - 1 && str_ends_with($host, substr($a, 1)))) {
                return $t;
            }
        }
        return $default;
    }

    /** @return list<string> */
    public static function resolve(string $host): array
    {
        $out = [];
        $recs = @dns_get_record($host, DNS_A | DNS_AAAA);
        foreach (is_array($recs) ? $recs : [] as $r) {
            $ip = $r['ip'] ?? $r['ipv6'] ?? null;
            if (is_string($ip)) {
                $out[] = $ip;
            }
        }
        if ($out === []) {
            $a = @gethostbynamel($host);
            $out = is_array($a) ? $a : [];
        }
        return $out;
    }
}
