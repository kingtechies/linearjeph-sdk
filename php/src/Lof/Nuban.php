<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** NUBAN check digits: weights 3,7,3,3,7,3,3,7,3,3,7,3,3,7,3 over the 6 digit bank code plus the 9 digit serial. */
final class Nuban
{
    private const WEIGHTS = [3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3];

    /** @throws LofException when the bank code is not 3 or 6 digits or the serial not 9 digits */
    public static function checkDigit(string $bankCode, string $serial9): int
    {
        if (!preg_match('/\A(\d{3}|\d{6})\z/', $bankCode)) {
            throw new LofException('bank code must be 3 or 6 digits');
        }
        if (!preg_match('/\A\d{9}\z/', $serial9)) {
            throw new LofException('serial must be 9 digits');
        }
        $s = str_pad($bankCode, 6, '0', STR_PAD_LEFT) . $serial9;
        $sum = 0;
        for ($i = 0; $i < 15; $i++) {
            $sum += (int) $s[$i] * self::WEIGHTS[$i];
        }
        return (10 - $sum % 10) % 10;
    }

    /** Whether a 10 digit account number matches its bank code. */
    public static function valid(string $bankCode, string $account): bool
    {
        if (!preg_match('/\A\d{10}\z/', $account)) {
            return false;
        }
        try {
            return (int) $account[9] === self::checkDigit($bankCode, substr($account, 0, 9));
        } catch (LofException) {
            return false;
        }
    }
}
