<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * Idempotency for your own money endpoints. A client that retries a transfer with the same `Idempotency-Key` gets the
 * first response back instead of moving money twice; the same key with a different request is refused (422); a retry
 * while the first call is still running gets 409.
 *
 *   $res = Idempotency::run($store, $request['headers']['Idempotency-Key'] ?? '', $method . $path . $body,
 *       fn () => ['status' => 201, 'body' => json_encode($transfer)]);
 *   // $res = ['status' => int, 'body' => string, 'replayed' => bool]
 *
 * Responses with status 5xx are not stored (the client may retry). The key must be 8 to 200 URL-safe characters.
 */
final class Idempotency
{
    /**
     * @param callable():array{status:int,body:string,headers?:array<string,string>} $handler
     * @return array{status:int,body:string,headers:array<string,string>,replayed:bool}
     */
    public static function run(IdempotencyStore $store, string $key, string $fingerprintSource, callable $handler, int $ttl = 86400, int $lockTtl = 60): array
    {
        if (!preg_match('/\A[A-Za-z0-9._:-]{8,200}\z/', $key)) {
            return self::err(400, 'idempotency_key_invalid', 'Idempotency-Key must be 8 to 200 letters, digits or . _ : -');
        }
        $fp = hash('sha256', $fingerprintSource);
        if (!$store->begin($key, $fp, $lockTtl)) {
            $row = $store->get($key);
            if ($row === null) {
                return self::err(409, 'idempotency_conflict', 'A request with this key is in progress.');
            }
            if (!hash_equals($row['fingerprint'], $fp)) {
                return self::err(422, 'idempotency_key_reused', 'This Idempotency-Key was used with a different request.');
            }
            if (!$row['done'] || $row['response'] === null) {
                return self::err(409, 'idempotency_in_progress', 'A request with this key is still running.');
            }
            return ['status' => (int) $row['response']['status'], 'body' => (string) $row['response']['body'], 'headers' => (array) ($row['response']['headers'] ?? []) + ['Idempotent-Replayed' => 'true'], 'replayed' => true];
        }
        try {
            $r = $handler();
        } catch (\Throwable $e) {
            $store->abort($key);
            throw $e;
        }
        $status = (int) $r['status'];
        if ($status >= 500) {
            $store->abort($key);
        } else {
            $store->finish($key, ['status' => $status, 'body' => (string) $r['body'], 'headers' => (array) ($r['headers'] ?? [])], $ttl);
        }
        return ['status' => $status, 'body' => (string) $r['body'], 'headers' => (array) ($r['headers'] ?? []), 'replayed' => false];
    }

    /** @return array{status:int,body:string,headers:array<string,string>,replayed:bool} */
    private static function err(int $status, string $code, string $message): array
    {
        return ['status' => $status, 'body' => json_encode(['error' => ['code' => $code, 'message' => $message]], JSON_UNESCAPED_SLASHES) ?: '{}', 'headers' => ['Content-Type' => 'application/json'], 'replayed' => false];
    }
}
