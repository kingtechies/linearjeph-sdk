<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** Per-endpoint firewall plumbing: `$lj->lof->net`. */
final class NetApi
{
    public function __construct(private readonly Rest $r)
    {
    }

    /** Request-level events from your guards: [{ip, path, status, ua, at}], at most 500 per call. @param list<array<string,mixed>> $events @return array<string,mixed> */
    public function events(array $events): array
    {
        if ($events === [] || count($events) > 500) {
            throw new LofException('send 1 to 500 events per batch');
        }
        return $this->r->write('POST', '/net/events', ['events' => array_values($events)]);
    }

    /** Creates the bundle signing key. The `lofbk_` key is in the answer once: store it as a secret. @return array<string,mixed> */
    public function bundleKey(): array
    {
        return $this->r->write('POST', '/net/bundle-key', null);
    }

    /** Active automatic blocks. @return array<string,mixed> */
    public function blocks(): array
    {
        return $this->r->read('/net/blocks');
    }

    /** Looks up to 100 IPs in the network intelligence database. @param list<string> $ips @return array<string,mixed> */
    public function lookup(array $ips): array
    {
        if ($ips === [] || count($ips) > 100) {
            throw new LofException('look up 1 to 100 IPs per call');
        }
        return $this->r->write('POST', '/net/lookup', ['ips' => array_values($ips)]);
    }
}
