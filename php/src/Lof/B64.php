<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** URL-safe base64 without padding (RFC 4648 section 5), strict on decode. */
final class B64
{
    public static function enc(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    /** Strict decode: returns null for padding, whitespace, the standard alphabet or any stray byte. */
    public static function dec(string $s): ?string
    {
        if ($s === '' || !preg_match('/\A[A-Za-z0-9_-]+\z/', $s) || strlen($s) % 4 === 1) {
            return null;
        }
        $raw = base64_decode(strtr($s, '-_', '+/'), true);
        return $raw === false ? null : $raw;
    }
}
