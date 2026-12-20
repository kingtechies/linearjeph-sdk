<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** In-memory store for tests and single-process tools. */
final class MemoryRefreshStore implements RefreshStore
{
    /** @var array<string,array{family:string,used:bool,exp:int}> */
    private array $rows = [];
    /** @var array<string,true> */
    private array $revoked = [];

    public function find(string $hash): ?array
    {
        return $this->rows[$hash] ?? null;
    }

    public function save(string $hash, string $family, int $exp): void
    {
        $this->rows[$hash] = ['family' => $family, 'used' => false, 'exp' => $exp];
    }

    public function consume(string $hash): bool
    {
        if (!isset($this->rows[$hash]) || $this->rows[$hash]['used']) {
            return false;
        }
        $this->rows[$hash]['used'] = true;
        return true;
    }

    public function revokeFamily(string $family): void
    {
        $this->revoked[$family] = true;
    }

    public function isRevoked(string $family): bool
    {
        return isset($this->revoked[$family]);
    }
}
