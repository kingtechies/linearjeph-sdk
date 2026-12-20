<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * Standard crypto only: argon2id (or bcrypt) for PINs, HMAC-SHA256 for webhooks, AES-256-GCM for sealing.
 *
 * PIN format: PHP has no scrypt, so hashPin() returns what password_hash() returns (`$argon2id$...`, or `$2y$...` when
 * the build has no argon2). That differs from the `scrypt$N$r$p$salt$hash` string of the Go, Ruby and other SDKs and is
 * verified by PHP only: keep one hash format per user database. verifyPin() answers false for a foreign format.
 */
final class Crypto
{
    /** Hashes a PIN or password with a fresh salt: argon2id when available, otherwise bcrypt (which only reads the first 72 bytes). */
    public static function hashPin(string $pin): string
    {
        $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
        $hash = password_hash($pin, $algo);
        if (!is_string($hash)) {
            throw new LofException('could not hash the PIN');
        }
        return $hash;
    }

    /** Constant-time check of a PIN against hashPin() output. */
    public static function verifyPin(string $pin, string $stored): bool
    {
        if (!str_starts_with($stored, '$')) {
            return false;
        }
        return password_verify($pin, $stored);
    }

    /**
     * Verifies header `t=<unix>,v1=<hex hmac-sha256(secret, "<t>.<body>")>`. $now is the current unix time; the
     * signature must also be within $toleranceS seconds of it.
     */
    public static function verifyWebhook(string $secret, string $body, string $header, int $now, int $toleranceS = 300): bool
    {
        if ($toleranceS <= 0) {
            $toleranceS = 300;
        }
        $t = null;
        $sigs = [];
        foreach (explode(',', $header) as $part) {
            $kv = explode('=', trim($part), 2);
            if (count($kv) !== 2) {
                continue;
            }
            if ($kv[0] === 't') {
                if (!preg_match('/\A-?\d{1,18}\z/', $kv[1])) {
                    return false;
                }
                $t = (int) $kv[1];
            } elseif ($kv[0] === 'v1') {
                $sigs[] = strtolower($kv[1]);
            }
        }
        if ($t === null || $sigs === [] || abs($now - $t) > $toleranceS) {
            return false;
        }
        $want = hash_hmac('sha256', $t . '.' . $body, $secret);
        $ok = false;
        foreach ($sigs as $s) {
            if (hash_equals($want, $s)) {
                $ok = true;
            }
        }
        return $ok;
    }

    /**
     * AES-256-GCM with a fresh 12 byte nonce. Returns `lofe1.<nonce_b64>.<ciphertext+tag_b64>` (standard base64).
     *
     * @throws LofException on a key that is not 32 bytes
     */
    public static function seal(string $key, string $plaintext, string $aad = ''): string
    {
        self::checkKey($key);
        $nonce = random_bytes(12);
        $tag = '';
        $ct = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad, 16);
        if ($ct === false || strlen($tag) !== 16) {
            throw new LofException('could not seal');
        }
        return 'lofe1.' . base64_encode($nonce) . '.' . base64_encode($ct . $tag);
    }

    /** Reverses seal(). @throws LofException when the key, the aad or the data is wrong */
    public static function open(string $key, string $sealed, string $aad = ''): string
    {
        self::checkKey($key);
        $parts = explode('.', $sealed);
        if (count($parts) !== 3 || $parts[0] !== 'lofe1') {
            throw new LofException('not a lofe1 value');
        }
        $nonce = base64_decode($parts[1], true);
        $blob = base64_decode($parts[2], true);
        if ($nonce === false || $blob === false || strlen($nonce) !== 12 || strlen($blob) < 16) {
            throw new LofException('malformed sealed value');
        }
        $pt = openssl_decrypt(substr($blob, 0, -16), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, substr($blob, -16), $aad);
        if ($pt === false) {
            throw new LofException('cannot open sealed value');
        }
        return $pt;
    }

    private static function checkKey(string $key): void
    {
        if (strlen($key) !== 32) {
            throw new LofException('key must be 32 bytes');
        }
    }
}
