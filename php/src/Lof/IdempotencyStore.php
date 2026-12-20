<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** Storage for Idempotency: implement over Redis or your database. */
interface IdempotencyStore
{
    /** Starts a request: true when this caller owns the key (new), false when it already exists. */
    public function begin(string $key, string $fingerprint, int $lockTtl): bool;

    /** @return array{fingerprint:string,done:bool,response:?array<string,mixed>}|null */
    public function get(string $key): ?array;

    /** @param array<string,mixed> $response */
    public function finish(string $key, array $response, int $ttl): void;

    /** Drops an unfinished key (the handler failed), so the client may retry. */
    public function abort(string $key): void;
}
