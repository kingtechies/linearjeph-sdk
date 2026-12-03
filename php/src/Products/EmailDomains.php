<?php
declare(strict_types=1);

namespace LinearJeph\Products;

/** Sending domains. */
final class EmailDomains
{
    private const BASE = '/api/v1/email/domains';

    public function __construct(private readonly Client $c)
    {
    }

    public function list(): array
    {
        return $this->c->get(self::BASE);
    }

    /** Adds a domain; the answer lists the DNS records to publish. */
    public function create(string $name): array
    {
        return $this->c->post(self::BASE, ['name' => $name]);
    }

    public function get(int|string $id): array
    {
        return $this->c->get(self::BASE . '/' . rawurlencode((string) $id));
    }

    public function verify(int|string $id): array
    {
        return $this->c->post(self::BASE . '/' . rawurlencode((string) $id) . '/verify');
    }

    /** Publishes the records for a domain that is in one of your LINEARJEPH DNS zones. */
    public function autoDns(int|string $id): array
    {
        return $this->c->post(self::BASE . '/' . rawurlencode((string) $id) . '/auto-dns');
    }

    public function delete(int|string $id): array
    {
        return $this->c->request('DELETE', self::BASE . '/' . rawurlencode((string) $id));
    }
}
