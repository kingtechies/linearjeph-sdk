<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * Refresh-token rotation with reuse detection. Each refresh token is single use; presenting an old one again revokes
 * every token in its family (the thief and the owner both have to log in again).
 *
 *   $first = Refresh::issue($store);                       // new login: new family
 *   $next  = Refresh::rotate($first['token'], $store);     // ['token', 'family', 'expires_at']
 *   Refresh::rotate($first['token'], $store);              // throws RefreshReuseException, family revoked
 */
final class Refresh
{
    /** @return array{token:string,family:string,expires_at:int} */
    public static function issue(RefreshStore $store, ?string $family = null, int $ttl = 2592000, ?int $now = null): array
    {
        if ($ttl < 1) {
            throw new LofException('ttl must be at least 1 second');
        }
        $family ??= bin2hex(random_bytes(12));
        if (!preg_match('/\A[0-9a-f]{8,64}\z/', $family)) {
            throw new LofException('family must be 8 to 64 hex characters');
        }
        if ($store->isRevoked($family)) {
            throw new LofException('family is revoked');
        }
        $token = 'lofr1.' . $family . '.' . B64::enc(random_bytes(32));
        $exp = ($now ?? time()) + $ttl;
        $store->save(self::hash($token), $family, $exp);
        return ['token' => $token, 'family' => $family, 'expires_at' => $exp];
    }

    /**
     * @return array{token:string,family:string,expires_at:int}
     * @throws RefreshReuseException when the token was already rotated
     * @throws LofException when the token is unknown, expired or its family is revoked
     */
    public static function rotate(string $token, RefreshStore $store, int $ttl = 2592000, ?int $now = null): array
    {
        $now ??= time();
        $row = $store->find(self::hash($token));
        if ($row === null || !str_starts_with($token, 'lofr1.')) {
            throw new LofException('refresh token is not valid');
        }
        if ($store->isRevoked($row['family'])) {
            throw new LofException('refresh token family is revoked');
        }
        if ($row['used']) {
            $store->revokeFamily($row['family']);
            throw new RefreshReuseException($row['family']);
        }
        if ($row['exp'] <= $now) {
            throw new LofException('refresh token has expired');
        }
        if (!$store->consume(self::hash($token))) {
            $store->revokeFamily($row['family']);
            throw new RefreshReuseException($row['family']);
        }
        return self::issue($store, $row['family'], $ttl, $now);
    }

    /** Logout: revokes the family of $token. */
    public static function revoke(string $token, RefreshStore $store): void
    {
        $row = $store->find(self::hash($token));
        if ($row !== null) {
            $store->revokeFamily($row['family']);
        }
    }

    private static function hash(string $token): string
    {
        return hash('sha256', $token);
    }
}
