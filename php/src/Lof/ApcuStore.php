<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * APCu-backed NonceStore and CounterStore: shared by every PHP-FPM worker on one host (not across hosts: use Redis
 * for a fleet). Needs ext-apcu with apc.enabled (and apc.enable_cli=1 on the CLI).
 */
final class ApcuStore implements NonceStore, CounterStore
{
    public function __construct(private readonly string $prefix = 'lof:')
    {
        if (!function_exists('apcu_add') || !(bool) ini_get('apc.enabled')) {
            throw new LofException('APCu is not available');
        }
    }

    public function add(string $key, int $ttl): bool
    {
        return apcu_add($this->prefix . $key, 1, max(1, $ttl));
    }

    public function incr(string $key, int $ttl): int
    {
        $k = $this->prefix . $key;
        apcu_add($k, 0, max(1, $ttl));
        $n = apcu_inc($k);
        return is_int($n) ? $n : 1;
    }

    public function ttl(string $key): int
    {
        $info = apcu_key_info($this->prefix . $key);
        if (!is_array($info) || !isset($info['creation_time'], $info['ttl'])) {
            return 0;
        }
        return max(0, (int) $info['creation_time'] + (int) $info['ttl'] - time());
    }
}
