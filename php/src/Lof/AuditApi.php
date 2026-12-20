<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * Tamper-evident audit log: `$lj->lof->audit`. Each event is chained to the one before it:
 * `hash = hex(SHA-256(prev_hash + "\n" + canonical_json({seq, at, actor, action, target, data})))`, genesis prev_hash is
 * 64 zeros. verifyChain() recomputes that locally, so you do not have to trust the server's own verify().
 */
final class AuditApi
{
    public const GENESIS = '0000000000000000000000000000000000000000000000000000000000000000';

    public function __construct(private readonly Rest $r)
    {
    }

    /**
     * Appends an event. $data must hold integers, strings, booleans, lists and objects (no floats: canonical JSON).
     *
     * @param array<string,mixed> $data
     * @return array<string,mixed> {seq, hash, prev_hash}
     */
    public function append(string $actor, string $action, string $target, array $data = [], ?string $at = null, ?string $idempotencyKey = null): array
    {
        Canonical::encode($data);
        $body = ['actor' => $actor, 'action' => $action, 'target' => $target, 'data' => $data === [] ? new \stdClass() : $data];
        if ($at !== null) {
            $body['at'] = $at;
        }
        return $this->r->write('POST', '/audit/events', $body, $idempotencyKey);
    }

    /** @return array<string,mixed> */
    public function list(?int $fromSeq = null, ?int $limit = null): array
    {
        return $this->r->read('/audit/events', ['from_seq' => $fromSeq, 'limit' => $limit]);
    }

    /** The server's own chain check: {ok, head_seq, head_hash, first_bad_seq}. @return array<string,mixed> */
    public function verify(): array
    {
        return $this->r->read('/audit/verify');
    }

    /** JSON lines, one event per line, from $fromSeq. Feed it to verifyChain(). */
    public function export(?int $fromSeq = null): string
    {
        return $this->r->raw('/audit/export', ['from_seq' => $fromSeq]);
    }

    /**
     * Recomputes the chain locally. $events is a decoded list of events, or the JSON lines / JSON array text of
     * export() (decoding the text keeps empty `{}` objects exact). Checks, for every event: contiguous seq, prev_hash is
     * the previous hash (64 zeros when seq is 1), and the hash matches. $expectedHead (for example the anchor hash from
     * the daily email) must equal the last hash when given.
     *
     * @param string|list<array<string,mixed>|\stdClass> $events
     * @return array{ok:bool,head_seq:?int,head_hash:?string,first_bad_seq:?int}
     */
    public static function verifyChain(string|array $events, ?string $expectedHead = null): array
    {
        if (is_string($events)) {
            $events = self::parse($events);
        }
        $prev = null;
        $prevSeq = null;
        $headSeq = null;
        foreach ($events as $e) {
            $e = $e instanceof \stdClass ? (array) $e : $e;
            $seq = $e['seq'] ?? null;
            if (!is_int($seq) || !is_string($e['hash'] ?? null) || !is_string($e['prev_hash'] ?? null)) {
                return self::bad($prevSeq === null ? (is_int($seq) ? $seq : 0) : $prevSeq + 1, $headSeq, $prev);
            }
            if ($prev === null) {
                $startOk = $seq !== 1 || $e['prev_hash'] === self::GENESIS;
            } else {
                $startOk = $seq === $prevSeq + 1 && $e['prev_hash'] === $prev;
            }
            $data = $e['data'] ?? [];
            if (($data instanceof \stdClass) === false && $data === []) {
                $data = new \stdClass();
            }
            try {
                $want = hash('sha256', $e['prev_hash'] . "\n" . Canonical::encode([
                    'seq' => $seq, 'at' => $e['at'] ?? null, 'actor' => $e['actor'] ?? null, 'action' => $e['action'] ?? null,
                    'target' => $e['target'] ?? null, 'data' => $data,
                ]));
            } catch (LofException) {
                return self::bad($seq, $headSeq, $prev);
            }
            if (!$startOk || !hash_equals($want, strtolower($e['hash']))) {
                return self::bad($seq, $headSeq, $prev);
            }
            $prev = $e['hash'];
            $prevSeq = $seq;
            $headSeq = $seq;
        }
        if ($expectedHead !== null && ($prev === null || !hash_equals(strtolower($expectedHead), strtolower($prev)))) {
            return ['ok' => false, 'head_seq' => $headSeq, 'head_hash' => $prev, 'first_bad_seq' => $headSeq];
        }
        return ['ok' => true, 'head_seq' => $headSeq, 'head_hash' => $prev, 'first_bad_seq' => null];
    }

    /** Hash of one event given the previous hash (what the server computes). @param array<string,mixed> $event */
    public static function hashEvent(string $prevHash, array $event): string
    {
        $data = $event['data'] ?? [];
        if ($data === []) {
            $data = new \stdClass();
        }
        return hash('sha256', $prevHash . "\n" . Canonical::encode([
            'seq' => $event['seq'], 'at' => $event['at'], 'actor' => $event['actor'], 'action' => $event['action'],
            'target' => $event['target'], 'data' => $data,
        ]));
    }

    /** @return list<\stdClass|array<string,mixed>> */
    private static function parse(string $text): array
    {
        $t = trim($text);
        if ($t === '') {
            return [];
        }
        if ($t[0] === '[') {
            $v = json_decode($t, false, 64);
            $out = is_array($v) ? $v : [];
        } else {
            $out = [];
            foreach (preg_split('/\r?\n/', $t) ?: [] as $line) {
                if (trim($line) !== '') {
                    $out[] = json_decode($line, false, 64);
                }
            }
        }
        foreach ($out as $i => $row) {
            if (!($row instanceof \stdClass)) {
                $out[$i] = [];
            } else {
                $out[$i] = (array) $row;
            }
        }
        return $out;
    }

    /** @return array{ok:bool,head_seq:?int,head_hash:?string,first_bad_seq:?int} */
    private static function bad(int $seq, ?int $headSeq, ?string $head): array
    {
        return ['ok' => false, 'head_seq' => $headSeq, 'head_hash' => $head, 'first_bad_seq' => $seq];
    }
}
