<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * Signed session values and cookie options.
 *
 *   $cookie = Session::sign('user:42', $secret, 3600);       // lofs1.<b64url canonical {"exp","iat","v"}>.<b64url mac>
 *   $value  = Session::verify($cookie, $secret);              // 'user:42', or null when tampered or expired
 *   header('Set-Cookie: ' . Session::cookie('__Host-sid', $cookie, ['max_age' => 3600]));
 *
 * Wire format (docs/lof/vectors-v2.json): mac = HMAC-SHA256(secret, "lofs1." + payload_b64url), valid while now < exp.
 * $secret may be a list for rotation: the first signs, all verify. The value is signed, not encrypted.
 */
final class Session
{
    /** @param string|list<string> $secret */
    public static function sign(string $value, string|array $secret, int $ttl, ?int $now = null): string
    {
        if ($ttl < 1) {
            throw new LofException('ttl must be at least 1 second');
        }
        $iat = $now ?? time();
        $body = 'lofs1.' . B64::enc(Canonical::encode(['v' => $value, 'iat' => $iat, 'exp' => $iat + $ttl]));
        return $body . '.' . B64::enc(hash_hmac('sha256', $body, self::first($secret), true));
    }

    /** @param string|list<string> $secret @return string|null the value, or null when the token is forged, malformed or expired */
    public static function verify(string $token, string|array $secret, ?int $now = null): ?string
    {
        return self::verifyFull($token, $secret, $now)['value'] ?? null;
    }

    /** @param string|list<string> $secret @return array{value:string,iat:int,exp:int}|null */
    public static function verifyFull(string $token, string|array $secret, ?int $now = null): ?array
    {
        $p = explode('.', $token);
        if (count($p) !== 3 || $p[0] !== 'lofs1') {
            return null;
        }
        $mac = B64::dec($p[2]);
        $raw = B64::dec($p[1]);
        if ($mac === null || $raw === null) {
            return null;
        }
        $body = $p[0] . '.' . $p[1];
        $ok = false;
        foreach ((array) $secret as $s) {
            if (hash_equals(hash_hmac('sha256', $body, (string) $s, true), $mac)) {
                $ok = true;
            }
        }
        $c = json_decode($raw, true, 8);
        if (!$ok || !is_array($c) || !is_string($c['v'] ?? null) || !is_int($c['exp'] ?? null) || !is_int($c['iat'] ?? null) || ($now ?? time()) >= $c['exp']) {
            return null;
        }
        return ['value' => $c['v'], 'iat' => $c['iat'], 'exp' => $c['exp']];
    }

    /**
     * Set-Cookie header value. Defaults: Secure, HttpOnly, SameSite=Lax, Path=/. A `__Host-` name forces Secure, Path=/
     * and no Domain (and refuses a Domain option); `__Secure-` forces Secure.
     *
     * @param array{max_age?:int,path?:string,domain?:string,secure?:bool,http_only?:bool,same_site?:string,partitioned?:bool} $o
     */
    public static function cookie(string $name, string $value, array $o = []): string
    {
        if (!preg_match('/\A[!#$%&\'*+.^_`|~0-9A-Za-z-]+\z/', $name)) {
            throw new LofException('cookie name is not valid');
        }
        if (preg_match('/[\x00-\x20;,"\\\\\x7f]/', $value)) {
            throw new LofException('cookie value has characters that need encoding');
        }
        $secure = $o['secure'] ?? true;
        $path = $o['path'] ?? '/';
        $site = ucfirst(strtolower($o['same_site'] ?? 'Lax'));
        if (!in_array($site, ['Lax', 'Strict', 'None'], true)) {
            throw new LofException('same_site must be Lax, Strict or None');
        }
        if ($site === 'None') {
            $secure = true;
        }
        if (str_starts_with($name, '__Host-')) {
            if (isset($o['domain'])) {
                throw new LofException('__Host- cookies cannot have a Domain');
            }
            $secure = true;
            $path = '/';
        }
        if (str_starts_with($name, '__Secure-')) {
            $secure = true;
        }
        if (preg_match('/[;\x00-\x1f]/', $path . ($o['domain'] ?? ''))) {
            throw new LofException('path or domain has invalid characters');
        }
        $parts = [$name . '=' . $value, 'Path=' . $path];
        if (isset($o['domain'])) {
            $parts[] = 'Domain=' . $o['domain'];
        }
        if (isset($o['max_age'])) {
            $parts[] = 'Max-Age=' . (int) $o['max_age'];
        }
        if ($secure) {
            $parts[] = 'Secure';
        }
        if ($o['http_only'] ?? true) {
            $parts[] = 'HttpOnly';
        }
        $parts[] = 'SameSite=' . $site;
        if (!empty($o['partitioned'])) {
            $parts[] = 'Partitioned';
        }
        return implode('; ', $parts);
    }

    /** @param string|list<string> $secret */
    private static function first(string|array $secret): string
    {
        $s = is_array($secret) ? (string) ($secret[0] ?? '') : $secret;
        if (strlen($s) < 16) {
            throw new LofException('session secret must be at least 16 bytes');
        }
        return $s;
    }
}
