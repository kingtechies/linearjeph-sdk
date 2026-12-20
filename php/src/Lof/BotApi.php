<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** Bot, AI-agent and rotation defense: `$lj->lof->bot`. Server side only. */
final class BotApi
{
    public function __construct(private readonly Rest $r)
    {
    }

    /**
     * Classifies a request without a challenge: {valid?, bot_score 0-100, verdict: human|likely_human|suspicious|bot|ai_agent|verified_bot, reasons}.
     *
     * @param array<string,mixed> $request ip, user_agent, headers, signals?, path?, account_ref?, login_failed?
     * @return array<string,mixed>
     */
    public function classify(array $request): array
    {
        return $this->r->write('POST', '/bot/classify', $request, null);
    }

    /** Verifies a `lofc_` pass token sent by the browser: single use, bound to the client. @return array<string,mixed> */
    public function verify(string $token, ?string $ip = null, ?string $userAgent = null): array
    {
        if (!preg_match('/\Alofc_[A-Za-z0-9_.\-]{10,2048}\z/', $token)) {
            throw new LofException('token is not a lofc_ pass token');
        }
        return $this->r->write('POST', '/bot/verify', array_filter(['token' => $token, 'ip' => $ip, 'user_agent' => $userAgent], static fn ($v) => $v !== null));
    }
}
