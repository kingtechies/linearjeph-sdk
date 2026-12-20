<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

use LinearJeph\Products\ApiError;
use LinearJeph\Products\Client;

/**
 * Shared transport for the LOF namespaces: reads, and writes that carry an Idempotency-Key and retry like GET does.
 * Money in any `*_kobo` field must be an int.
 *
 * @internal
 */
final class Rest
{
    public const BASE = '/api/v1/lof';

    public function __construct(private readonly Client $c)
    {
    }

    public function client(): Client
    {
        return $this->c;
    }

    /** @param array<string,scalar|null> $query @return array<string,mixed> @throws ApiError */
    public function read(string $path, array $query = []): array
    {
        return $this->c->get(self::BASE . $path, $query === [] ? null : $query);
    }

    /** @param array<string,scalar|null> $query @throws ApiError */
    public function raw(string $path, array $query = []): string
    {
        return $this->c->download(self::BASE . $path, $query === [] ? null : $query);
    }

    /**
     * @param array<string,mixed>|null $body
     * @return array<string,mixed>
     * @throws ApiError|LofException
     */
    public function write(string $method, string $path, ?array $body, ?string $key = null): array
    {
        if ($body !== null) {
            self::rejectFloatMoney($body);
        }
        $key = ($key === null || $key === '') ? 'lof-' . bin2hex(random_bytes(16)) : $key;
        [$retries, $backoffMs] = $this->c->retryPolicy();
        $last = null;
        for ($attempt = 0; $attempt <= $retries; $attempt++) {
            if ($attempt > 0) {
                $wait = $backoffMs * (2 ** ($attempt - 1));
                $wait += random_int(0, intdiv($wait, 4));
                if ($last instanceof ApiError && $last->retryAfter() > 0) {
                    $wait = min($last->retryAfter(), 30) * 1000;
                }
                usleep($wait * 1000);
            }
            try {
                return $this->c->request($method, self::BASE . $path, $body, null, ['Idempotency-Key' => $key]);
            } catch (ApiError $e) {
                $last = $e;
                if ($e->status() !== 0 && $e->status() !== 429 && $e->status() < 500) {
                    throw $e;
                }
            }
        }
        throw $last;
    }

    /** Money is integer kobo: a float in any *_kobo field is a bug and is refused before it leaves the process. @param array<mixed> $body */
    public static function rejectFloatMoney(array $body): void
    {
        foreach ($body as $k => $v) {
            if (is_array($v)) {
                self::rejectFloatMoney($v);
            } elseif (is_string($k) && str_ends_with($k, '_kobo') && $v !== null && !is_int($v)) {
                throw new LofException("$k must be an integer number of kobo");
            }
        }
    }

    /** A path segment id: letters, digits, dot, dash, underscore. @throws LofException */
    public static function id(string|int $id, string $what = 'id'): string
    {
        $s = (string) $id;
        if (!preg_match('/\A[A-Za-z0-9._-]{1,128}\z/', $s) || $s === '.' || $s === '..') {
            throw new LofException("$what is not valid");
        }
        return rawurlencode($s);
    }
}
