<?php
declare(strict_types=1);

namespace Linearjeph\Prophecy;

/** What every oracle tool returns. $raw is the whole answer, including fields added after this release. */
final class OracleResult
{
    public readonly string $tool;
    public readonly string $title;
    /** evidence, framework or tradition */
    public readonly string $basis;
    public readonly string $note;
    public readonly string $version;
    /** Null when the server sends none. */
    public readonly ?OraclePlain $plain;
    public readonly string $summary;
    /** @var list<array{title:string,kind:string,data:mixed,note?:string}> */
    public readonly array $sections;
    /** @var list<array{do:string,why:string,when?:string}> */
    public readonly array $actions;
    /** @var list<array{title:string,url:string}> */
    public readonly array $sources;
    public readonly string $confidence;
    /** @var list<string> */
    public readonly array $limits;
    /** @var array<string,mixed> */
    public readonly array $data;

    /** @param array<string,mixed> $raw */
    public function __construct(public readonly array $raw)
    {
        foreach (['tool', 'title', 'basis', 'note', 'version', 'summary', 'confidence'] as $k) {
            $this->$k = is_scalar($raw[$k] ?? null) ? (string) $raw[$k] : '';
        }
        foreach (['sections', 'actions', 'sources', 'limits', 'data'] as $k) {
            $this->$k = is_array($raw[$k] ?? null) ? $raw[$k] : [];
        }
        $p = $raw['plain'] ?? null;
        $this->plain = is_array($p) ? new OraclePlain(
            (string) ($p['what'] ?? ''),
            (string) ($p['means'] ?? ''),
            (string) ($p['next'] ?? ''),
            (string) ($p['trust'] ?? ''),
            (array) ($p['words'] ?? []),
        ) : null;
    }
}
