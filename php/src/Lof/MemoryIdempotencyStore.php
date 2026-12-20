<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** In-process IdempotencyStore for tests and single-process tools. */
final class MemoryIdempotencyStore implements IdempotencyStore
{
    /** @var array<string,array{fingerprint:string,done:bool,response:?array<string,mixed>,exp:int}> */
    private array $rows = [];
    /** @var callable|null */
    private $clock;

    public function __construct(?callable $clock = null)
    {
        $this->clock = $clock;
    }

    public function begin(string $key, string $fingerprint, int $lockTtl): bool
    {
        $row = $this->rows[$key] ?? null;
        if ($row !== null && $row['exp'] > $this->now()) {
            return false;
        }
        $this->rows[$key] = ['fingerprint' => $fingerprint, 'done' => false, 'response' => null, 'exp' => $this->now() + $lockTtl];
        return true;
    }

    public function get(string $key): ?array
    {
        $row = $this->rows[$key] ?? null;
        if ($row === null || $row['exp'] <= $this->now()) {
            return null;
        }
        return ['fingerprint' => $row['fingerprint'], 'done' => $row['done'], 'response' => $row['response']];
    }

    public function finish(string $key, array $response, int $ttl): void
    {
        if (isset($this->rows[$key])) {
            $this->rows[$key]['done'] = true;
            $this->rows[$key]['response'] = $response;
            $this->rows[$key]['exp'] = $this->now() + $ttl;
        }
    }

    public function abort(string $key): void
    {
        if (isset($this->rows[$key]) && !$this->rows[$key]['done']) {
            unset($this->rows[$key]);
        }
    }

    private function now(): int
    {
        return $this->clock !== null ? (int) ($this->clock)() : time();
    }
}
