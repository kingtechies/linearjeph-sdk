<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * HMAC-bound double-submit CSRF tokens. The token is bound to the session id, so a token minted for one session is
 * useless in another (wire format: nonce.b64url(HMAC(secret, "lofcsrf1|sid|nonce")), see docs/lof/vectors-v2.json), and an attacker who can plant a cookie (subdomain takeover) still cannot forge one.
 *
 *   $token = Csrf::issue($sessionId, $secret);          // put in a cookie AND a form field / header
 *   Csrf::verify($sessionId, $secret, $headerToken);    // true
 *   Csrf::verifyDoubleSubmit($sessionId, $secret, $cookieToken, $headerToken);
 */
final class Csrf
{
    public static function issue(string $sessionId, string $secret): string
    {
        self::need($sessionId, $secret);
        $nonce = B64::enc(random_bytes(18));
        return $nonce . '.' . self::mac($sessionId, $secret, $nonce);
    }

    public static function verify(string $sessionId, string $secret, string $token): bool
    {
        if ($sessionId === '' || strlen($secret) < 16) {
            return false;
        }
        $p = explode('.', $token);
        if (count($p) !== 2 || B64::dec($p[0]) === null || strlen($p[0]) > 64) {
            return false;
        }
        return hash_equals(self::mac($sessionId, $secret, $p[0]), $p[1]);
    }

    /** Cookie and header (or form field) must be identical and the token must be valid for this session. */
    public static function verifyDoubleSubmit(string $sessionId, string $secret, string $cookieToken, string $submitted): bool
    {
        return $cookieToken !== '' && hash_equals($cookieToken, $submitted) && self::verify($sessionId, $secret, $cookieToken);
    }

    /** True for methods that never change state and need no token. */
    public static function isSafeMethod(string $method): bool
    {
        return in_array(strtoupper($method), ['GET', 'HEAD', 'OPTIONS', 'TRACE'], true);
    }

    private static function mac(string $sid, string $secret, string $nonce): string
    {
        return B64::enc(hash_hmac('sha256', 'lofcsrf1|' . $sid . '|' . $nonce, $secret, true));
    }

    private static function need(string $sid, string $secret): void
    {
        if ($sid === '' || strlen($secret) < 16) {
            throw new LofException('a session id and a secret of at least 16 bytes are required');
        }
    }
}
