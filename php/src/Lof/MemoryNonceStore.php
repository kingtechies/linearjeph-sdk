<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** In-process NonceStore and counter with expiry (tests, CLI, single-worker servers). Not shared between processes. */
final class MemoryNonceStore implements NonceStore, CounterStore
{
    /** @var array<string,array{0:int,1:int}> key => [expires_at, count] */
    private array $rows = [];
    /** @var callable|null */
    private $clock;
    private int $max;

    /** @param callable|null $clock fn(): int unix time, for tests */
    public function __construct(?callable $clock = null, int $maxEntries = 100000)
    {
        $this->clock = $clock;
        $this->max = $maxEntries;
    }

    public function add(string $key, int $ttl): bool
    {
        $now = $this->now();
        $this->gc($now);
        if (isset($this->rows[$key]) && $this->rows[$key][0] > $now) {
            return false;
        }
        $this->rows[$key] = [$now + max(1, $ttl), 1];
        return true;
    }

    /** Adds 1 to a counter that lives $ttl seconds from its first hit and returns the new value. */
    public function incr(string $key, int $ttl): int
    {
        $now = $this->now();
        $this->gc($now);
        if (!isset($this->rows[$key]) || $this->rows[$key][0] <= $now) {
            $this->rows[$key] = [$now + max(1, $ttl), 0];
        }
        return ++$this->rows[$key][1];
    }

    /** Seconds until the key expires (0 when absent). */
    public function ttl(string $key): int
    {
        $now = $this->now();
        return isset($this->rows[$key]) ? max(0, $this->rows[$key][0] - $now) : 0;
    }

    private function now(): int
    {
        return $this->clock !== null ? (int) ($this->clock)() : time();
    }

    private function gc(int $now): void
    {
        if (count($this->rows) < $this->max) {
            return;
        }
        foreach ($this->rows as $k => $r) {
            if ($r[0] <= $now) {
                unset($this->rows[$k]);
            }
        }
        if (count($this->rows) >= $this->max) {
            // memory guard: drop the oldest quarter rather than grow without bound
            $this->rows = array_slice($this->rows, (int) ($this->max / 4), null, true);
        }
    }
}
