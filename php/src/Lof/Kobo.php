<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * Strict integer-kobo input check. Money must never be a float: `12.5`, `"12.50"`, `"1e3"`, `true`, `null`, `NaN` and
 * numbers beyond int64 are all refused. Digits-only strings ("250000") are accepted because form and JSON inputs often
 * arrive as strings.
 */
final class Kobo
{
    /** @throws LofException when $v is not a whole number of kobo within int64 */
    public static function check(mixed $v, bool $allowNegative = false): int
    {
        if (is_int($v)) {
            $n = $v;
        } elseif (is_string($v) && preg_match('/\A-?(0|[1-9]\d{0,18})\z/', $v) === 1) {
            if ((string) (int) $v !== $v && $v !== '-0') {
                throw new LofException('amount is outside the int64 range');
            }
            $n = (int) $v;
        } else {
            throw new LofException('amount must be a whole number of kobo (an integer, never a float)');
        }
        if ($n < 0 && !$allowNegative) {
            throw new LofException('amount cannot be negative');
        }
        return $n;
    }

    public static function valid(mixed $v, bool $allowNegative = false): bool
    {
        try {
            self::check($v, $allowNegative);
            return true;
        } catch (LofException) {
            return false;
        }
    }
}
