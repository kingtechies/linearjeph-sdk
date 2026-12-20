<?php
declare(strict_types=1);

namespace LinearJeph\Products;

/**
 * cards: read your LJ Cards. The API key needs the `cards` scope. Read only: creating, funding, closing, revealing and
 * sharing cards happens in the dashboard and is deliberately not offered here.
 *
 *   foreach ($lj->cards->list()['results'] as $card) { echo $card['number_masked'], ' ', $card['balance'], "\n"; }
 */
final class Cards
{
    private const BASE = '/api/v1/cards';

    public function __construct(private readonly Client $c)
    {
    }

    /** Cards your organization can spend from, always as ['results' => [...]]. @return array<string,mixed> @throws ApiError */
    public function list(): array
    {
        $r = $this->c->get(self::BASE);
        return array_key_exists('data', $r) && !isset($r['results']) ? ['results' => $r['data']] : $r;
    }

    /** One card: masked number, last4, exp, status, balance, currency, limits, monthly_spent. @return array<string,mixed> @throws ApiError */
    public function get(int|string $id): array
    {
        return $this->c->get(self::BASE . '/' . self::id($id));
    }

    /** A card's transactions. @return array<string,mixed> @throws ApiError */
    public function transactions(int|string $id, ?int $limit = null, ?int $offset = null): array
    {
        return $this->c->get(self::BASE . '/' . self::id($id) . '/transactions', ['limit' => $limit, 'offset' => $offset]);
    }

    /**
     * POSTs an order to $path paying with an LJ Card (`pay_with_card`). Returns the decoded answer, or an ApprovalPending
     * when the order needs a team approval first (HTTP 202).
     *
     * @param array<string,mixed> $body
     * @return array<string,mixed>|ApprovalPending
     * @throws ApiError
     */
    public function pay(string $path, array $body, int|string|null $cardId = null): array|ApprovalPending
    {
        $body['pay_with'] = 'ljcard';
        if ($cardId !== null && $cardId !== '') {
            $body['ljcard_id'] = $cardId;
        }
        $res = $this->c->request('POST', $path, $body);
        if ($this->c->lastStatus() === 202 || ($res['status'] ?? null) === 'approval_pending') {
            return new ApprovalPending($res['approval'] ?? null, $res);
        }
        return $res;
    }

    private static function id(int|string $id): string
    {
        $id = (string) $id;
        if (!preg_match('/^[A-Za-z0-9._-]+$/', $id)) {
            throw new \InvalidArgumentException('card id is not valid');
        }
        return rawurlencode($id);
    }
}
