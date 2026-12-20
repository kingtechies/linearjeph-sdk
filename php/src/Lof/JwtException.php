<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * A token that failed verification. The message names the reason; never show it to the end user. `$reason` is the
 * stable cross-language code (jwt_malformed, jwt_too_large, jwt_alg_not_allowed, jwt_crit, jwt_bad_signature,
 * jwt_key_mismatch, jwt_unknown_kid, jwt_expired, jwt_claim, jwt_max_age).
 */
class JwtException extends LofException
{
    public function __construct(string $message = '', public readonly string $reason = 'jwt_malformed')
    {
        parent::__construct($message);
    }
}
