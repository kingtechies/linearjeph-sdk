<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** Replay protection: each nonce may be used once inside its time window. */
final class Nonce
{
    /**
     * @return bool true the first time $nonce is seen, false for a replay
     * @throws LofException on an empty or oversized nonce
     */
    public static function check(NonceStore $store, string $nonce, int $ttl = 300): bool
    {
        if ($nonce === '' || strlen($nonce) > 256 || preg_match('/[\x00-\x1f]/', $nonce)) {
            throw new LofException('nonce must be 1 to 256 printable characters');
        }
        return $store->add('lofn1:' . hash('sha256', $nonce), $ttl);
    }

    /** A fresh random nonce (128 bits, URL-safe). */
    public static function generate(): string
    {
        return B64::enc(random_bytes(16));
    }
}
