<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** IPv4 and IPv6 CIDR matching on packed addresses. IPv4-mapped IPv6 (::ffff:a.b.c.d) is treated as the IPv4 address. */
final class Cidr
{
    /** @return string|null packed 4 or 16 byte address, null when $ip is not an IP literal */
    public static function pack(string $ip): ?string
    {
        $ip = trim($ip);
        if ($ip === '' || strlen($ip) > 45 || preg_match('/[%\s\/]/', $ip)) {
            return null;
        }
        $p = @inet_pton($ip);
        if ($p === false) {
            return null;
        }
        if (strlen($p) === 16 && str_starts_with($p, str_repeat("\0", 10) . "\xff\xff")) {
            return substr($p, 12);
        }
        return $p;
    }

    /** True when $cidr (`10.0.0.0/8`, `2001:db8::/32` or a bare address) contains $ip. Malformed input never matches. */
    public static function contains(string $cidr, string $ip): bool
    {
        $addr = self::pack($ip);
        if ($addr === null) {
            return false;
        }
        $parts = explode('/', trim($cidr), 2);
        $net = self::pack($parts[0]);
        if ($net === null || strlen($net) !== strlen($addr)) {
            return false;
        }
        $max = strlen($net) * 8;
        if (isset($parts[1])) {
            if (!preg_match('/\A\d{1,3}\z/', $parts[1])) {
                return false;
            }
            $bits = (int) $parts[1];
            if ($bits > $max) {
                return false;
            }
        } else {
            $bits = $max;
        }
        $full = intdiv($bits, 8);
        if ($full > 0 && substr($net, 0, $full) !== substr($addr, 0, $full)) {
            return false;
        }
        $rem = $bits % 8;
        if ($rem === 0) {
            return true;
        }
        $mask = (0xff << (8 - $rem)) & 0xff;
        return (ord($net[$full]) & $mask) === (ord($addr[$full]) & $mask);
    }

    /** @param iterable<string> $cidrs */
    public static function containsAny(iterable $cidrs, string $ip): bool
    {
        foreach ($cidrs as $c) {
            if (self::contains((string) $c, $ip)) {
                return true;
            }
        }
        return false;
    }
}
