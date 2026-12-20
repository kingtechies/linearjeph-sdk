<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** Fraud cases opened automatically for review and deny decisions: `$lj->lof->cases`. */
final class CasesApi
{
    public function __construct(private readonly Rest $r)
    {
    }

    /** @return array<string,mixed> {count, results} */
    public function list(?string $status = null, ?int $limit = null, ?int $offset = null): array
    {
        if ($status !== null && !in_array($status, ['open', 'assigned', 'resolved'], true)) {
            throw new LofException('status must be open, assigned or resolved');
        }
        return $this->r->read('/cases', ['status' => $status, 'limit' => $limit, 'offset' => $offset]);
    }

    /** @return array<string,mixed> */
    public function get(string|int $id): array
    {
        return $this->r->read('/cases/' . Rest::id($id, 'case id'));
    }

    /** @return array<string,mixed> */
    public function assign(string|int $id, string $assigneeEmail, ?string $idempotencyKey = null): array
    {
        return $this->r->write('POST', '/cases/' . Rest::id($id, 'case id') . '/assign', ['assignee_email' => $assigneeEmail], $idempotencyKey);
    }

    /** Adds a note to the case. @return array<string,mixed> */
    public function note(string|int $id, string $text, ?string $idempotencyKey = null): array
    {
        if (trim($text) === '') {
            throw new LofException('note text is empty');
        }
        return $this->r->write('POST', '/cases/' . Rest::id($id, 'case id') . '/notes', ['text' => $text], $idempotencyKey);
    }

    /**
     * Resolves the case: confirmed_fraud, false_positive or escalated. confirmed_fraud records outcome fraud on the
     * assessment and false_positive records legit; $reportToConsortium also files a consortium report.
     *
     * @return array<string,mixed>
     */
    public function resolve(string|int $id, string $resolution, ?string $note = null, bool $reportToConsortium = false, ?string $category = null, ?string $idempotencyKey = null): array
    {
        if (!in_array($resolution, ['confirmed_fraud', 'false_positive', 'escalated'], true)) {
            throw new LofException('resolution must be confirmed_fraud, false_positive or escalated');
        }
        $body = ['resolution' => $resolution];
        if ($note !== null) {
            $body['note'] = $note;
        }
        if ($reportToConsortium) {
            $body['report_to_consortium'] = true;
            if ($category !== null) {
                $body['category'] = $category;
            }
        }
        return $this->r->write('POST', '/cases/' . Rest::id($id, 'case id') . '/resolve', $body, $idempotencyKey);
    }
}
