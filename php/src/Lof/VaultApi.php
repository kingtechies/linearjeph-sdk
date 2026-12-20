<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * Tokenization vault: `$lj->lof->vault`. Keeps raw BVN, NIN, phone, email, address, date of birth, account numbers,
 * ID documents and free text out of your database. Card numbers are refused (they put you in PCI scope): the SDK
 * refuses anything that looks like a card number before it leaves the process. detokenize() needs an API key with the
 * `lof_vault` scope.
 */
final class VaultApi
{
    public const KINDS = ['bvn', 'nin', 'phone', 'email', 'address', 'dob', 'account', 'id_document', 'free_text'];

    public function __construct(private readonly Rest $r)
    {
    }

    /** @return array<string,mixed> {token: lofv_..., masked, kind} */
    public function tokenize(string $kind, string $value, ?string $idempotencyKey = null): array
    {
        if (!in_array($kind, self::KINDS, true)) {
            throw new LofException('unknown vault kind');
        }
        if ($value === '' || strlen($value) > 65536) {
            throw new LofException('value is empty or too large');
        }
        if (self::looksLikeCardNumber($value)) {
            throw new LofException('card numbers are not stored: use your card processor');
        }
        return $this->r->write('POST', '/vault/tokenize', ['kind' => $kind, 'value' => $value], $idempotencyKey);
    }

    /** Returns the raw value. Every call is audited with $reason. @return array<string,mixed> {value, kind} */
    public function detokenize(string $token, string $reason, ?string $idempotencyKey = null): array
    {
        self::token($token);
        if (trim($reason) === '') {
            throw new LofException('a reason is required');
        }
        return $this->r->write('POST', '/vault/detokenize', ['token' => $token, 'reason' => $reason], $idempotencyKey);
    }

    /** Crypto-erases the value behind $token. @return array<string,mixed> */
    public function delete(string $token): array
    {
        self::token($token);
        return $this->r->write('DELETE', '/vault/' . rawurlencode($token), null);
    }

    /** @return array<string,mixed> */
    public function stats(): array
    {
        return $this->r->read('/vault/stats');
    }

    /** Re-wraps the data key under the current master key (owner, step-up). @return array<string,mixed> */
    public function rotate(): array
    {
        return $this->r->write('POST', '/vault/rotate', null);
    }

    /** True when $value is 13 to 19 digits (spaces and dashes allowed) that pass the Luhn check. */
    public static function looksLikeCardNumber(string $value): bool
    {
        $d = preg_replace('/[\s-]/', '', $value) ?? '';
        if (!preg_match('/\A\d{13,19}\z/', $d)) {
            return false;
        }
        $sum = 0;
        $alt = false;
        for ($i = strlen($d) - 1; $i >= 0; $i--) {
            $n = (int) $d[$i];
            if ($alt) {
                $n *= 2;
                if ($n > 9) {
                    $n -= 9;
                }
            }
            $sum += $n;
            $alt = !$alt;
        }
        return $sum % 10 === 0;
    }

    private static function token(string $t): void
    {
        if (!preg_match('/\Alofv_[A-Za-z0-9]{10,64}\z/', $t)) {
            throw new LofException('token is not a lofv_ token');
        }
    }
}
