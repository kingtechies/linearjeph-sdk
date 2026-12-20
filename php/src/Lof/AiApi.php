<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** LLM firewall for your own AI features: `$lj->lof->ai`. */
final class AiApi
{
    public function __construct(private readonly Rest $r)
    {
    }

    /**
     * Inspects text going into ($direction `input`) or coming out of (`output`) a model: {verdict: allow|flag|block, score, findings}.
     *
     * @param array<string,mixed>|null $context {tools: [...], user_ref}
     * @return array<string,mixed>
     */
    public function inspect(string $direction, string $text, ?array $context = null): array
    {
        if (!in_array($direction, ['input', 'output'], true)) {
            throw new LofException('direction must be input or output');
        }
        return $this->r->write('POST', '/ai/inspect', array_filter(['direction' => $direction, 'text' => $text, 'context' => $context], static fn ($v) => $v !== null));
    }

    /** Decides whether an agent may call a tool with these arguments. @param array<string,mixed> $args @param array<string,mixed>|null $policy @return array<string,mixed> */
    public function toolGuard(string $tool, array $args, string $userRef, ?array $policy = null): array
    {
        Rest::rejectFloatMoney($args);
        return $this->r->write('POST', '/ai/tool-guard', array_filter(['tool' => $tool, 'args' => $args === [] ? new \stdClass() : $args, 'user_ref' => $userRef, 'policy' => $policy], static fn ($v) => $v !== null));
    }
}
