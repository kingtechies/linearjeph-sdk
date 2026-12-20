<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** Counter with expiry for rate limits: implement over Redis (INCR + EXPIRE), APCu or a database. */
interface CounterStore
{
    /** Adds 1 to a counter that lives $ttl seconds from its first hit and returns the new value. */
    public function incr(string $key, int $ttl): int;

    /** Seconds until the counter expires (0 when absent). */
    public function ttl(string $key): int;
}
