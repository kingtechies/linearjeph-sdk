<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** Webhook endpoints: `$lj->lof->webhooks`. Deliveries carry `LOF-Signature: t=<unix>,v1=<hmac>`; verify them with verify(). */
final class WebhooksApi
{
    public const EVENTS = ['assessment.decided', 'case.opened', 'case.resolved', 'consortium.hit', 'recon.break', 'posture.red'];

    public function __construct(private readonly Rest $r)
    {
    }

    /** @return array<string,mixed> */
    public function list(): array
    {
        return $this->r->read('/webhooks');
    }

    /** Registers an https endpoint. The `whsec_` secret is in the answer once. @param list<string> $events @return array<string,mixed> */
    public function create(string $url, array $events, ?string $idempotencyKey = null): array
    {
        if (!str_starts_with(strtolower($url), 'https://')) {
            throw new LofException('webhook url must be https');
        }
        foreach ($events as $e) {
            if (!in_array($e, self::EVENTS, true)) {
                throw new LofException("unknown webhook event $e");
            }
        }
        return $this->r->write('POST', '/webhooks', ['url' => $url, 'events' => array_values($events)], $idempotencyKey);
    }

    /** @return array<string,mixed> */
    public function delete(string|int $id): array
    {
        return $this->r->write('DELETE', '/webhooks/' . Rest::id($id, 'webhook id'), null);
    }

    /** Sends a test event. @return array<string,mixed> */
    public function test(string|int $id): array
    {
        return $this->r->write('POST', '/webhooks/' . Rest::id($id, 'webhook id') . '/test', null);
    }

    /** @return array<string,mixed> */
    public function deliveries(string|int $id): array
    {
        return $this->r->read('/webhooks/' . Rest::id($id, 'webhook id') . '/deliveries');
    }

    /**
     * Verifies a delivery. $signature is the `LOF-Signature` header value, or the whole headers array (any case).
     * The timestamp must be within $toleranceS of $now; use the raw request body, not re-encoded JSON.
     *
     * @param string|array<string,string|list<string>> $signature
     */
    public static function verify(string $secret, string $body, string|array $signature, ?int $now = null, int $toleranceS = 300): bool
    {
        if (is_array($signature)) {
            $found = '';
            foreach ($signature as $k => $v) {
                if (strtolower((string) $k) === 'lof-signature') {
                    $found = is_array($v) ? (string) ($v[0] ?? '') : (string) $v;
                }
            }
            $signature = $found;
        }
        return Crypto::verifyWebhook($secret, $body, $signature, $now ?? time(), $toleranceS);
    }
}
