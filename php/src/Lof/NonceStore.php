<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** Set-if-absent store with expiry: implement over Redis `SET key 1 NX EX ttl` or an equivalent. */
interface NonceStore
{
    /** @return bool true when the key was new (and is now stored for $ttl seconds), false when it already existed */
    public function add(string $key, int $ttl): bool;
}
