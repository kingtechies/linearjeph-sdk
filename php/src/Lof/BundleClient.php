<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

use LinearJeph\Products\ApiError;

/**
 * Fetches, verifies and caches the signed policy bundle. The bundle is cached for `ttl` seconds (default 60), refreshed
 * with `If-None-Match`, and an older version never replaces a newer one (replay protection). On a fetch error the last
 * good bundle keeps serving; with none, get() returns null and the guard decides (fail-open by default).
 */
final class BundleClient
{
    private ?array $bundle = null;
    private ?string $etag = null;
    private int $fetchedAt = 0;
    private int $goodAt = 0;
    private ?string $lastError = null;
    /** @var callable|null */
    private $clock;

    /** @param array{ttl?:int,clock?:callable,timeout?:float,max_stale?:int} $opts */
    public function __construct(private readonly Api $lof, private readonly string $bundleKey, private readonly array $opts = [])
    {
        Bundle::checkKey($bundleKey);
        $this->clock = $opts['clock'] ?? null;
    }

    /** The verified bundle, or null when none could be loaded (or the cached one is older than max_stale, default 1 day). @return array<string,mixed>|null */
    public function get(): ?array
    {
        $now = $this->now();
        $ttl = (int) ($this->opts['ttl'] ?? 60);
        if ($this->bundle !== null && $now - $this->fetchedAt < $ttl) {
            return $this->bundle;
        }
        try {
            $this->refresh();
        } catch (\Throwable $e) {
            $this->lastError = $e->getMessage();
            $this->fetchedAt = $now - max(0, $ttl - 5); // retry in about five seconds, keep serving the old bundle
        }
        if ($this->bundle !== null && $now - $this->goodAt > (int) ($this->opts['max_stale'] ?? 86400)) {
            return null;
        }
        return $this->bundle;
    }

    public function lastError(): ?string
    {
        return $this->lastError;
    }

    /** Forces a fetch. @throws ApiError|LofException */
    public function refresh(): void
    {
        $client = $this->lof->client();
        $headers = $this->etag !== null ? ['If-None-Match' => $this->etag] : null;
        $t = (float) ($this->opts['timeout'] ?? 5.0);
        try {
            $raw = $client->withOptions($t, 0, fn () => $client->download('/api/v1/lof/net/policy-bundle', null, $headers));
        } catch (ApiError $e) {
            if ($e->status() === 304 && $this->bundle !== null) {
                $this->fetchedAt = $this->goodAt = $this->now();
                return;
            }
            throw $e;
        }
        $new = Bundle::verify($raw, $this->bundleKey);
        $old = $this->bundle['version'] ?? null;
        $ver = $new['version'] ?? null;
        if (is_int($old) && is_int($ver) && $ver < $old) {
            throw new LofException('bundle is older than the one in use');
        }
        $this->bundle = $new;
        $this->etag = $client->lastHeaders()['etag'] ?? null;
        $this->fetchedAt = $this->goodAt = $this->now();
        $this->lastError = null;
    }

    private function now(): int
    {
        return $this->clock !== null ? (int) ($this->clock)() : time();
    }
}
