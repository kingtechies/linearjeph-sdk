<?php
declare(strict_types=1);

namespace LinearJeph\Products;

/** Sent messages (bodies are not stored). */
final class EmailMessages
{
    private const BASE = '/api/v1/email/messages';

    public function __construct(private readonly Client $c)
    {
    }

    public function list(?string $status = null, ?int $limit = null, ?int $offset = null): array
    {
        return $this->c->get(self::BASE, ['status' => $status, 'limit' => $limit, 'offset' => $offset]);
    }

    public function get(int|string $id): array
    {
        return $this->c->get(self::BASE . '/' . rawurlencode((string) $id));
    }
}
