<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * Custom rules (JSONLogic subset: var, ==, !=, >, >=, <, <=, and, or, !, in, between): `$lj->lof->rules`.
 * A rule can only raise a decision, never lower it.
 *
 *   $lj->lof->rules->create(['name' => 'big night transfer', 'when' => ['and' => [['>' => [['var' => 'amount_kobo'], 50000000]], ['==' => [['var' => 'event'], 'transfer']]]], 'then' => ['decision' => 'review']]);
 */
final class RulesApi
{
    public function __construct(private readonly Rest $r)
    {
    }

    /** @return array<string,mixed> */
    public function list(): array
    {
        return $this->r->read('/rules');
    }

    /** @param array<string,mixed> $rule {name, when, then, enabled?} @return array<string,mixed> */
    public function create(array $rule, ?string $idempotencyKey = null): array
    {
        return $this->r->write('POST', '/rules', $rule, $idempotencyKey);
    }

    /** @param array<string,mixed> $rule @return array<string,mixed> */
    public function update(string|int $id, array $rule, ?string $idempotencyKey = null): array
    {
        return $this->r->write('PUT', '/rules/' . Rest::id($id, 'rule id'), $rule, $idempotencyKey);
    }

    /** @return array<string,mixed> */
    public function delete(string|int $id): array
    {
        return $this->r->write('DELETE', '/rules/' . Rest::id($id, 'rule id'), null);
    }

    /** Previews a rule against a sample assess request without saving anything. @param array<string,mixed> $rule @param array<string,mixed> $request @return array<string,mixed> */
    public function test(array $rule, array $request): array
    {
        return $this->r->write('POST', '/rules/test', ['rule' => $rule, 'request' => $request]);
    }
}
