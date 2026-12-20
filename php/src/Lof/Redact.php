<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * PII redaction for logs. Replaces BVN/NIN-shaped 11 digit numbers, Nigerian phone numbers, emails, card numbers (Luhn
 * checked), NUBAN-shaped 10 digit account numbers next to the word "account", `ljk_` API keys, bearer tokens and
 * JWTs. Also a Monolog processor (Monolog 2 arrays and Monolog 3 LogRecord objects):
 *
 *   $logger->pushProcessor(new \LinearJeph\Lof\Redact());
 */
final class Redact
{
    /** Context keys whose value is dropped entirely, whatever it holds. */
    private const SECRET_KEYS = '/\A(password|passwd|pin|secret|token|api_?key|authorization|cookie|set-cookie|bvn|nin|card|cvv|cvc|pan|otp)\z/i';

    public static function text(string $s): string
    {
        $s = preg_replace('/\bljk_[A-Za-z0-9_]{8,}/', 'ljk_[REDACTED]', $s) ?? $s;
        $s = preg_replace('/\b(lofbk_|whsec_|lofc_|lofr1\.|lofs1\.)[A-Za-z0-9_.\-]{8,}/', '$1[REDACTED]', $s) ?? $s;
        $s = preg_replace('/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/', '[JWT REDACTED]', $s) ?? $s;
        $s = preg_replace('/\b(Bearer|Basic)\s+[A-Za-z0-9._~+\/=-]{8,}/i', '$1 [REDACTED]', $s) ?? $s;
        $s = preg_replace_callback('/\b[\w.+-]+@[\w-]+(\.[\w-]+)+\b/u', static fn (array $m): string => self::maskEmail($m[0]), $s) ?? $s;
        $s = preg_replace_callback('/(?<![\d])(?:\d[ -]?){12,18}\d(?![\d])/', static fn (array $m): string => VaultApi::looksLikeCardNumber($m[0]) ? '[CARD REDACTED]' : $m[0], $s) ?? $s;
        $s = preg_replace('/(?<![\d+])(?:\+?234[ -]?|0)[789][01]\d[ -]?\d{3}[ -]?\d{4}(?!\d)/', '[PHONE REDACTED]', $s) ?? $s;
        $s = preg_replace('/\b(account|acct|a\/c|nuban)(\s*(?:no\.?|number|num)?\s*[:#=-]?\s*)(\d{10})\b/i', '$1$2[ACCOUNT REDACTED]', $s) ?? $s;
        $s = preg_replace('/(?<![\d])\d{11}(?![\d])/', '[ID REDACTED]', $s) ?? $s;
        return $s;
    }

    /** @param mixed $v @return mixed */
    public static function value(mixed $v, int $depth = 0): mixed
    {
        if (is_string($v)) {
            return self::text($v);
        }
        if (is_array($v) && $depth < 8) {
            $out = [];
            foreach ($v as $k => $x) {
                $out[$k] = is_string($k) && preg_match(self::SECRET_KEYS, $k) ? '[REDACTED]' : self::value($x, $depth + 1);
            }
            return $out;
        }
        if ($v instanceof \Stringable) {
            return self::text((string) $v);
        }
        return $v;
    }

    /** Monolog processor entry point. @param array<string,mixed>|object $record @return array<string,mixed>|object */
    public function __invoke(array|object $record): array|object
    {
        if (is_array($record)) {
            $record['message'] = self::text((string) ($record['message'] ?? ''));
            $record['context'] = self::value($record['context'] ?? []);
            $record['extra'] = self::value($record['extra'] ?? []);
            return $record;
        }
        if (method_exists($record, 'with') && isset($record->message)) {
            return $record->with(message: self::text((string) $record->message), context: self::value((array) $record->context), extra: self::value((array) $record->extra));
        }
        return $record;
    }

    private static function maskEmail(string $e): string
    {
        $at = strrpos($e, '@');
        return ($at === false || $at < 1) ? '[EMAIL REDACTED]' : substr($e, 0, 1) . '***' . substr($e, $at);
    }
}
