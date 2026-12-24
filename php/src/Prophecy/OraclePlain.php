<?php
declare(strict_types=1);

namespace Linearjeph\Prophecy;

/** A result in everyday words. */
final class OraclePlain
{
    /** @param list<array{term:string,meaning:string}> $words */
    public function __construct(
        public readonly string $what,
        public readonly string $means,
        public readonly string $next,
        public readonly string $trust,
        public readonly array $words,
    ) {
    }
}
