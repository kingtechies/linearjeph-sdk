<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * Money is integer kobo everywhere. Floats are rejected (a float amount is a bug, not a number to round) and every
 * operation that would leave the int range throws \OverflowException instead of turning into a float.
 */
final class Money
{
    /** "12.30" to 1230. Rejects floats in scientific form, commas, spaces and more than two decimals. @throws LofException */
    public static function parse(string $text): int
    {
        if (!preg_match('/\A(-?)(0|[1-9][0-9]{0,15})(?:\.([0-9]{1,2}))?\z/', $text, $m)) {
            throw new LofException('not a money amount: ' . json_encode($text));
        }
        $kobo = (int) ($m[2] . str_pad($m[3] ?? '', 2, '0'));
        return $m[1] === '-' ? -$kobo : $kobo;
    }

    /** 1230 to "12.30". @throws LofException on a float or a non-int */
    public static function format(int $kobo): string
    {
        $neg = $kobo < 0;
        if ($kobo === PHP_INT_MIN) {
            return '-92233720368547758.08';
        }
        $u = $neg ? -$kobo : $kobo;
        return ($neg ? '-' : '') . intdiv($u, 100) . '.' . str_pad((string) ($u % 100), 2, '0', STR_PAD_LEFT);
    }

    /** Checked a + b. @throws \OverflowException */
    public static function add(int $a, int $b): int
    {
        $r = $a + $b;
        if (!is_int($r)) {
            throw new \OverflowException('money overflow');
        }
        return $r;
    }

    /** Checked a - b. @throws \OverflowException */
    public static function sub(int $a, int $b): int
    {
        $r = $a - $b;
        if (!is_int($r)) {
            throw new \OverflowException('money overflow');
        }
        return $r;
    }

    /**
     * Splits $total across $ratios by the largest remainder method; ties go to the lower index. The parts add up to
     * $total exactly.
     *
     * @param list<int> $ratios non-negative, not all zero
     * @return list<int>
     * @throws LofException|\OverflowException
     */
    public static function allocate(int $total, array $ratios): array
    {
        if ($ratios === [] || !array_is_list($ratios)) {
            throw new LofException('allocate needs at least one ratio');
        }
        $sum = 0;
        foreach ($ratios as $r) {
            if (!is_int($r) || $r < 0) {
                throw new LofException('ratios must be non-negative integers');
            }
            $sum = self::add($sum, $r);
        }
        if ($sum === 0) {
            throw new LofException('ratios must not all be zero');
        }
        if ($total === PHP_INT_MIN) {
            throw new \OverflowException('money overflow');
        }
        $neg = $total < 0;
        $abs = $neg ? -$total : $total;
        $parts = [];
        $rems = [];
        $left = $abs;
        foreach ($ratios as $i => $r) {
            $p = self::mul($abs, $r);
            $parts[$i] = intdiv($p, $sum);
            $rems[$i] = $p % $sum;
            $left -= $parts[$i];
        }
        while ($left > 0) {
            $best = 0;
            foreach ($rems as $i => $rem) {
                if ($rem > $rems[$best]) {
                    $best = $i;
                }
            }
            $parts[$best]++;
            $rems[$best] = -1;
            $left--;
        }
        return array_map(static fn (int $p): int => $neg ? -$p : $p, $parts);
    }

    /** amount * bps / 10000, rounded half up: (amount * bps + 5000) intdiv 10000. @throws LofException|\OverflowException */
    public static function feeBps(int $amountKobo, int $bps): int
    {
        if ($amountKobo < 0 || $bps < 0) {
            throw new LofException('amount and bps must not be negative');
        }
        return intdiv(self::add(self::mul($amountKobo, $bps), 5000), 10000);
    }

    /** Checked a * b for non-negative operands. @throws \OverflowException */
    private static function mul(int $a, int $b): int
    {
        if ($a !== 0 && $b > intdiv(PHP_INT_MAX, $a)) {
            throw new \OverflowException('money overflow');
        }
        return $a * $b;
    }
}
