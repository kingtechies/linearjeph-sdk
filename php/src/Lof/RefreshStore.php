<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** Storage for refresh tokens: implement it over Redis or your database. Only SHA-256 hashes of tokens are stored. */
interface RefreshStore
{
    /** @return array{family:string,used:bool,exp:int}|null */
    public function find(string $hash): ?array;

    public function save(string $hash, string $family, int $exp): void;

    /** Atomically marks the token used; true only for the one caller that flipped it. */
    public function consume(string $hash): bool;

    public function revokeFamily(string $family): void;

    public function isRevoked(string $family): bool;
}
