<?php
declare(strict_types=1);

namespace LinearJeph\Products;

/** An order that needs a team approval before the LJ Card is charged (HTTP 202 {"status": "approval_pending"}). */
final class ApprovalPending
{
    public const STATUS = 'approval_pending';

    /** @param array<string,mixed> $body */
    public function __construct(public readonly int|string|null $approval, public readonly array $body = [])
    {
    }
}
