<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

use LinearJeph\Products\ApiError;
use LinearJeph\Products\Client;

/**
 * lof: the LOF (Layers of Fintech) API. The API key needs the `lof` scope and the organization an active LOF
 * subscription. Server side only: never ship an `ljk_` key in a browser or mobile app. Tokenise identifiers first
 * (Lof::tokenize) so raw BVN, NIN, phone, email and account numbers never leave your system.
 *
 *   $res = $lj->lof->assess(['event' => 'transfer', 'event_id' => 'evt-123', 'amount_kobo' => 250000,
 *       'identifiers' => [['kind' => 'bvn', 'token' => Lof::tokenize('bvn', $bvn)]]]);
 *   $res['decision'];   // allow | step_up | review | deny
 *
 * Reads retry 429, 5xx and network errors. Writes carry an Idempotency-Key and are retried the same way, because the
 * key makes a repeat safe.
 */
final class Api
{
    private const BASE = '/api/v1/lof';

    public readonly CasesApi $cases;
    public readonly ReportsApi $reports;
    public readonly WebhooksApi $webhooks;
    public readonly ScreenListsApi $screenLists;
    public readonly VaultApi $vault;
    public readonly AuditApi $audit;
    public readonly RulesApi $rules;
    public readonly BotApi $bot;
    public readonly NetApi $net;
    public readonly AiApi $ai;
    private readonly Rest $rest;

    public function __construct(private readonly Client $c)
    {
        $this->rest = new Rest($c);
        $this->cases = new CasesApi($this->rest);
        $this->reports = new ReportsApi($this->rest);
        $this->webhooks = new WebhooksApi($this->rest);
        $this->screenLists = new ScreenListsApi($this->rest);
        $this->vault = new VaultApi($this->rest);
        $this->audit = new AuditApi($this->rest);
        $this->rules = new RulesApi($this->rest);
        $this->bot = new BotApi($this->rest);
        $this->net = new NetApi($this->rest);
        $this->ai = new AiApi($this->rest);
    }

    /** The underlying product client (the guards use it for short-timeout calls). @internal */
    public function client(): Client
    {
        return $this->c;
    }

    /**
     * Screens a name against sanctions lists (OFAC SDN, UN consolidated) and your own lists: {matches: [...], lists}.
     * $threshold is 0-100 (server default 85).
     *
     * @return array<string,mixed>
     */
    public function screen(string $name, string $kind = 'person', ?string $dob = null, ?string $country = null, ?int $threshold = null, ?string $idempotencyKey = null): array
    {
        if (trim($name) === '' || !in_array($kind, ['person', 'entity'], true)) {
            throw new LofException('screen needs a name and a kind of person or entity');
        }
        if ($threshold !== null && ($threshold < 0 || $threshold > 100)) {
            throw new LofException('threshold must be 0 to 100');
        }
        $body = array_filter(['name' => $name, 'kind' => $kind, 'dob' => $dob, 'country' => $country, 'threshold' => $threshold], static fn ($v) => $v !== null);
        return $this->write('POST', '/screen', $body, $idempotencyKey);
    }

    /** Screening list versions and counts. @return array<string,mixed> @throws ApiError */
    public function screenStatus(): array
    {
        return $this->c->get(self::BASE . '/screen/status');
    }

    /** Same as reports() (your consortium reports), named so it does not clash with the `reports` namespace. @return array<string,mixed> @throws ApiError */
    public function consortiumReports(): array
    {
        return $this->reports();
    }

    /** {subscribed, tier, interval, current_period_end}. @return array<string,mixed> @throws ApiError */
    public function status(): array
    {
        return $this->c->get(self::BASE . '/status');
    }

    /** Dashboard summary: decisions, top reasons, the ten layers, posture, reconciliation, network. @return array<string,mixed> @throws ApiError */
    public function overview(): array
    {
        return $this->c->get(self::BASE . '/overview');
    }

    /**
     * Scores one event: {assessment_id, decision, score, layers, reasons, consortium, limits, algorithm}. The request
     * needs `event` and should carry a unique `event_id` (it is the Idempotency-Key unless $idempotencyKey is given).
     * Amounts are integer kobo.
     *
     * @param array<string,mixed> $request
     * @return array<string,mixed>
     * @throws ApiError|LofException
     */
    public function assess(array $request, ?string $idempotencyKey = null): array
    {
        $eid = $request['event_id'] ?? null;
        return $this->write('POST', '/assess', $request, $idempotencyKey ?? (is_string($eid) ? $eid : null));
    }

    /** Feeds the real result back for calibration: fraud, legit, chargeback or mule. @return array<string,mixed> @throws ApiError|LofException */
    public function outcome(string $assessmentId, string $outcome, ?string $idempotencyKey = null): array
    {
        if (!in_array($outcome, ['fraud', 'legit', 'chargeback', 'mule'], true)) {
            throw new LofException('outcome must be fraud, legit, chargeback or mule');
        }
        return $this->write('POST', '/assessments/' . self::id($assessmentId) . '/outcome', ['outcome' => $outcome], $idempotencyKey);
    }

    /** Past assessments, filtered by decision and event; $limit and $offset are skipped when null. @return array<string,mixed> @throws ApiError */
    public function assessments(?string $decision = null, ?string $event = null, ?int $limit = null, ?int $offset = null): array
    {
        return $this->c->get(self::BASE . '/assessments', ['decision' => $decision, 'event' => $event, 'limit' => $limit, 'offset' => $offset]);
    }

    /**
     * Looks identifiers up in the consortium: {hits: [...]}.
     *
     * @param list<array{kind:string,token:string}> $identifiers tokens, never raw values
     * @param list<string> $ips raw IP addresses
     * @return array<string,mixed>
     * @throws ApiError
     */
    public function check(array $identifiers = [], array $ips = [], ?string $idempotencyKey = null): array
    {
        return $this->write('POST', '/consortium/check', ['identifiers' => array_values($identifiers), 'ips' => array_values($ips)], $idempotencyKey);
    }

    /**
     * Files a consortium report (kind, token or ip, category, description, evidence_refs, occurred_at). It stays
     * pending until LOF staff review it.
     *
     * @param array<string,mixed> $report
     * @return array<string,mixed>
     * @throws ApiError
     */
    public function report(array $report, ?string $idempotencyKey = null): array
    {
        return $this->write('POST', '/consortium/reports', $report, $idempotencyKey);
    }

    /** Your organization's own consortium reports with status. @return array<string,mixed> @throws ApiError */
    public function reports(): array
    {
        return $this->c->get(self::BASE . '/consortium/reports');
    }

    /** @return array<string,mixed> @throws ApiError */
    public function policyGet(): array
    {
        return $this->c->get(self::BASE . '/policy');
    }

    /** Replaces the policy (deny, review, step_up, step_up_events, consortium_identity_action, ...). @param array<string,mixed> $policy @return array<string,mixed> @throws ApiError */
    public function policyPut(array $policy, ?string $idempotencyKey = null): array
    {
        return $this->write('PUT', '/policy', $policy, $idempotencyKey);
    }

    /** Sends a lof.manifest/1 manifest (never source code) and returns the scored run. @param array<string,mixed> $manifest @return array<string,mixed> @throws ApiError */
    public function posture(array $manifest, ?string $idempotencyKey = null): array
    {
        return $this->write('POST', '/posture', $manifest, $idempotencyKey);
    }

    /** The latest posture run. @return array<string,mixed> @throws ApiError */
    public function postureLatest(): array
    {
        return $this->c->get(self::BASE . '/posture');
    }

    /**
     * Reconciles a day: {as_of, accounts: [{ref, kind, balance_kobo}], bank_balance_kobo, tolerance_kobo}, all integer
     * kobo. Answer: {id, status: balanced|break, difference_kobo, explain}.
     *
     * @param array<string,mixed> $snapshot
     * @return array<string,mixed>
     * @throws ApiError
     */
    public function ledgerSnapshot(array $snapshot, ?string $idempotencyKey = null): array
    {
        return $this->write('POST', '/ledger/snapshots', $snapshot, $idempotencyKey);
    }

    /** Records a sweep: {from_ref, to_ref, amount_kobo, at, reference}. @param array<string,mixed> $sweep @return array<string,mixed> @throws ApiError */
    public function sweep(array $sweep, ?string $idempotencyKey = null): array
    {
        return $this->write('POST', '/ledger/sweeps', $sweep, $idempotencyKey);
    }

    /** Last snapshots, sweeps and the current status. @return array<string,mixed> @throws ApiError */
    public function ledger(): array
    {
        return $this->c->get(self::BASE . '/ledger');
    }

    /**
     * @param array<string,mixed> $body
     * @return array<string,mixed>
     * @throws ApiError
     */
    private function write(string $method, string $path, array $body, ?string $key): array
    {
        return $this->rest->write($method, $path, $body, $key);
    }

    private static function id(string $id): string
    {
        if (!preg_match('/\A[A-Za-z0-9._-]+\z/', $id)) {
            throw new LofException('assessment id is not valid');
        }
        return rawurlencode($id);
    }
}
