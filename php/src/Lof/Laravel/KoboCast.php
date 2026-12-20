<?php
declare(strict_types=1);

namespace LinearJeph\Lof\Laravel;

use LinearJeph\Lof\Kobo;

/**
 * Eloquent cast for integer-kobo columns: reads as int, refuses to write a float or a decimal string.
 *
 *   protected $casts = ['amount_kobo' => \LinearJeph\Lof\Laravel\KoboCast::class];
 *   $tx->amount_kobo = 12.5;     // throws LofException instead of silently rounding money
 *
 * It has the same get/set shape as Illuminate\Contracts\Database\Eloquent\CastsAttributes, which Eloquent calls by name.
 */
final class KoboCast
{
    /** @param mixed $model @param array<string,mixed> $attributes */
    public function get($model, string $key, mixed $value, array $attributes): ?int
    {
        return $value === null ? null : Kobo::check($value, true);
    }

    /** @param mixed $model @param array<string,mixed> $attributes */
    public function set($model, string $key, mixed $value, array $attributes): ?int
    {
        return $value === null ? null : Kobo::check($value, true);
    }
}
