<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * Regulatory report drafts for your compliance officer: `$lj->lof->reports`. Drafts are labelled DRAFT, identifiers are
 * masked, and nothing is filed for you: submit through your own NFIU goAML account.
 */
final class ReportsApi
{
    public function __construct(private readonly Rest $r)
    {
    }

    /** Suspicious transaction report draft from cases. @param list<int|string> $caseIds @return array<string,mixed> */
    public function str(array $caseIds, string $narrative, ?string $idempotencyKey = null): array
    {
        if ($caseIds === []) {
            throw new LofException('case_ids is empty');
        }
        return $this->r->write('POST', '/reports/str', ['case_ids' => array_values($caseIds), 'narrative' => $narrative], $idempotencyKey);
    }

    /** Currency transaction report draft for $from..$to (YYYY-MM-DD). @return array<string,mixed> */
    public function ctr(string $from, string $to, ?string $idempotencyKey = null): array
    {
        return $this->r->write('POST', '/reports/ctr', ['from' => $from, 'to' => $to], $idempotencyKey);
    }

    /** @return array<string,mixed> */
    public function list(): array
    {
        return $this->r->read('/reports');
    }

    /** Raw report body: json, csv or goAML-shaped xml. */
    public function download(string|int $id, string $format = 'json'): string
    {
        if (!in_array($format, ['json', 'csv', 'xml'], true)) {
            throw new LofException('format must be json, csv or xml');
        }
        return $this->r->raw('/reports/' . Rest::id($id, 'report id') . '/download', ['format' => $format]);
    }
}
