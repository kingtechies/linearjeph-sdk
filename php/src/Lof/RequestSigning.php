<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * Service-to-service request signing (wire format in docs/lof/vectors-v2.json). Header `LOF-Signature: t=<unix>,v1=<hex>`
 * where v1 = HMAC-SHA256(secret, "lofreq1\n" METHOD "\n" path-with-query "\n" t "\n" sha256hex(body)). Valid within +-300 s.
 *
 *   $h = RequestSigning::sign('POST', '/internal/payout', $body, $secret);          // ['LOF-Signature' => 't=...,v1=...']
 *   RequestSigning::verify($secret, 'POST', '/internal/payout', $body, $h, nonces: $store);
 *
 * Replay protection is optional: pass a NonceStore and each signature is accepted once.
 */
final class RequestSigning
{
    /** @return array<string,string> */
    public static function sign(string $method, string $path, string $body, string $secret, ?int $now = null): array
    {
        if (strlen($secret) < 16) {
            throw new LofException('signing secret must be at least 16 bytes');
        }
        $t = $now ?? time();
        return ['LOF-Signature' => 't=' . $t . ',v1=' . self::mac($method, $path, $body, $t, $secret)];
    }

    /**
     * @param string|array<string,string|list<string>> $headers the LOF-Signature header value, or request headers (any case)
     * @param NonceStore|null $nonces when given, a signature seen before is refused (replay)
     */
    public static function verify(string $secret, string $method, string $path, string $body, string|array $headers, ?int $now = null, int $toleranceS = 300, ?NonceStore $nonces = null): bool
    {
        if (strlen($secret) < 16) {
            return false;
        }
        $header = $headers;
        if (is_array($headers)) {
            $header = '';
            foreach ($headers as $k => $v) {
                if (strtolower((string) $k) === 'lof-signature') {
                    $header = is_array($v) ? (string) ($v[0] ?? '') : (string) $v;
                }
            }
        }
        $parts = [];
        foreach (explode(',', (string) $header) as $kv) {
            $pair = explode('=', trim($kv), 2);
            if (count($pair) === 2) {
                $parts[$pair[0]] = $pair[1];
            }
        }
        $t = $parts['t'] ?? '';
        $v1 = strtolower($parts['v1'] ?? '');
        if (!preg_match('/\A\d{1,12}\z/', $t) || !preg_match('/\A[0-9a-f]{64}\z/', $v1)) {
            return false;
        }
        if (abs(($now ?? time()) - (int) $t) > max(1, $toleranceS)) {
            return false;
        }
        if (!hash_equals(self::mac($method, $path, $body, (int) $t, $secret), $v1)) {
            return false;
        }
        return $nonces === null || Nonce::check($nonces, $v1, max(1, $toleranceS) * 2);
    }

    /** Alias of sign(), named as in the contract (sign_request). @return array<string,string> */
    public static function signRequest(string $method, string $path, string $body, string $secret, ?int $now = null): array
    {
        return self::sign($method, $path, $body, $secret, $now);
    }

    /** Alias of verify(), named as in the contract (verify_request). @param string|array<string,string|list<string>> $headers */
    public static function verifyRequest(string $secret, string $method, string $path, string $body, string|array $headers, ?int $now = null, int $toleranceS = 300, ?NonceStore $nonces = null): bool
    {
        return self::verify($secret, $method, $path, $body, $headers, $now, $toleranceS, $nonces);
    }

    private static function mac(string $method, string $path, string $body, int $t, string $secret): string
    {
        return hash_hmac('sha256', "lofreq1\n" . strtoupper($method) . "\n" . $path . "\n" . $t . "\n" . hash('sha256', $body), $secret);
    }
}
