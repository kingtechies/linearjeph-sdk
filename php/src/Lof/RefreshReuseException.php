<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** Reuse of a rotated refresh token: the whole family was revoked. Treat the session as stolen. */
final class RefreshReuseException extends LofException
{
    public function __construct(public readonly string $family)
    {
        parent::__construct('refresh token reuse detected, family revoked');
    }
}
