<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** Your own screening lists (blocklists, staff exclusions): `$lj->lof->screenLists`. */
final class ScreenListsApi
{
    public function __construct(private readonly Rest $r)
    {
    }

    /** @return array<string,mixed> */
    public function list(): array
    {
        return $this->r->read('/screen/lists');
    }

    /** @param list<array{name:string,dob?:string,note?:string}> $entries @return array<string,mixed> */
    public function create(string $name, array $entries, ?string $idempotencyKey = null): array
    {
        return $this->r->write('POST', '/screen/lists', ['name' => $name, 'entries' => array_values($entries)], $idempotencyKey);
    }

    /** @return array<string,mixed> */
    public function delete(string|int $id): array
    {
        return $this->r->write('DELETE', '/screen/lists/' . Rest::id($id, 'list id'), null);
    }
}
