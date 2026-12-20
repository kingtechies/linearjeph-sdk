<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * LOF (Layers of Fintech) identifier tokens and masking. Raw BVN, NIN, phone, email and account numbers never need to
 * leave your system: send `lofh1_` tokens instead.
 *
 *   Lof::tokenize('bvn', '222-1234-5678');   // lofh1_634bec07...
 *   Lof::mask('phone', '08031234567');       // +234803****567
 *
 * Related static helpers: Money (integer kobo), Nuban (check digits), Crypto (PIN hashing, webhooks, AES-256-GCM).
 */
final class Lof
{
    /** @throws LofException when the value is not valid for the kind */
    public static function normalize(string $kind, string $value): string
    {
        switch ($kind) {
            case 'bvn':
            case 'nin':
                $d = self::digits($value);
                if (strlen($d) !== 11) {
                    throw new LofException("invalid $kind: must be 11 digits");
                }
                return $d;
            case 'phone':
                $d = self::digits($value);
                if (strlen($d) === 11 && $d[0] === '0') {
                    $d = '234' . substr($d, 1);
                } elseif (strlen($d) === 10 && in_array($d[0], ['7', '8', '9'], true)) {
                    $d = '234' . $d;
                }
                if (strlen($d) !== 13 || !str_starts_with($d, '234')) {
                    throw new LofException('invalid phone: not a Nigerian phone number');
                }
                return $d;
            case 'email':
                $s = self::lower(trim($value));
                if (substr_count($s, '@') !== 1) {
                    throw new LofException('invalid email: needs exactly one @');
                }
                [$local, $domain] = explode('@', $s, 2);
                $plus = strpos($local, '+');
                if ($plus !== false) {
                    $local = substr($local, 0, $plus);
                }
                if ($domain === 'googlemail.com') {
                    $domain = 'gmail.com';
                }
                if ($domain === 'gmail.com') {
                    $local = str_replace('.', '', $local);
                }
                if ($local === '' || !str_contains($domain, '.') || str_starts_with($domain, '.') || str_ends_with($domain, '.')) {
                    throw new LofException('invalid email: not an email address');
                }
                return $local . '@' . $domain;
            case 'account':
                if (!preg_match('/\A(\d{3}|\d{6})[:\/-](\d{10})\z/', trim($value), $m)) {
                    throw new LofException('invalid account: expected bank:nuban with a 3 or 6 digit bank code and 10 digit account');
                }
                return str_pad($m[1], 6, '0', STR_PAD_LEFT) . ':' . $m[2];
            case 'device':
                $s = trim($value);
                $n = preg_match_all('/./su', $s);
                if ($n === false || $n < 1 || $n > 256 || !preg_match('//u', $s)) {
                    throw new LofException('invalid device: must be 1 to 256 characters');
                }
                return $s;
            case 'ip':
                $s = trim($value);
                if (filter_var($s, FILTER_VALIDATE_IP) === false) {
                    throw new LofException('invalid ip: not an IP address');
                }
                $packed = inet_pton($s);
                if ($packed === false) {
                    throw new LofException('invalid ip: not an IP address');
                }
                return (string) inet_ntop($packed);
        }
        throw new LofException("invalid $kind: unknown kind");
    }

    /** "lofh1_" + hex(SHA-256("lof:v1:" + kind + ":" + normalized)). @throws LofException */
    public static function tokenize(string $kind, string $value): string
    {
        return 'lofh1_' . hash('sha256', 'lof:v1:' . $kind . ':' . self::normalize($kind, $value));
    }

    /** bvn/nin `222*****678`, phone `+234803****567`, email `a***@example.ng`, account `012****789`. @throws LofException */
    public static function mask(string $kind, string $value): string
    {
        switch ($kind) {
            case 'bvn':
            case 'nin':
                $n = self::normalize($kind, $value);
                return substr($n, 0, 3) . '*****' . substr($n, 8);
            case 'phone':
                $n = self::normalize($kind, $value);
                return '+' . substr($n, 0, 6) . '****' . substr($n, 10);
            case 'email':
                self::normalize($kind, $value);
                $s = self::lower(trim($value));
                $first = preg_match('/\A./su', $s, $m) === 1 ? $m[0] : substr($s, 0, 1);
                return $first . '***' . substr($s, (int) strpos($s, '@'));
            case 'account':
                $a = substr(self::normalize($kind, $value), 7);
                return substr($a, 0, 3) . '****' . substr($a, 7);
        }
        throw new LofException("invalid $kind: cannot be masked");
    }

    private static function digits(string $s): string
    {
        return (string) preg_replace('/\D+/', '', $s);
    }

    private static function lower(string $s): string
    {
        return function_exists('mb_strtolower') ? mb_strtolower($s, 'UTF-8') : strtolower($s);
    }
}
