<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * In-app WAF heuristics: SQL injection, XSS, path traversal and command injection signals on the path, the query and
 * every string inside a JSON body. Score based and report-only by default; `block` mode stops requests whose score
 * reaches the threshold. This is a cheap first filter, not a replacement for parameterised queries and output
 * escaping.
 *
 *   $r = Waf::inspect(['path' => '/search', 'query' => ['q' => "' OR 1=1 --"], 'json' => $decodedBody]);
 *   $r['score'];     // 0 for clean input
 *   $r['findings'];  // [['type' => 'sqli', 'rule' => 'tautology', 'weight' => 5, 'where' => 'query.q'], ...]
 *   Waf::verdict($r, 'block');   // 'block' | 'report' | 'allow'
 */
final class Waf
{
    public const DEFAULT_THRESHOLD = 5;

    /** type, rule, weight, pattern (applied to the lower-cased, url-decoded string) */
    private const RULES = [
        ['sqli', 'union_select', 5, '/\bunion\b[\s\/*()+]+(all[\s\/*()+]+)?select\b/'],
        ['sqli', 'tautology', 5, '/[\'"`)]\s*(or|and)\s+[\w\'"`(]+\s*(=|<|>|like\s+[\'"%])/'],
        ['sqli', 'tautology_numeric', 5, '/\b\d+\s+(or|and)\s+(\d+|\'[^\']*\'|"[^"]*")\s*(=|<|>|like\b)\s*[\d\'"]/'],
        ['sqli', 'comment_tail', 3, '/[\'"`)]\s*(--|#|\/\*)/'],
        ['sqli', 'stacked', 5, '/;\s*(drop|delete|insert|update|alter|truncate|create|exec(ute)?|shutdown)\b/'],
        ['sqli', 'time_based', 5, '/\b(sleep\s*\(\s*\d|pg_sleep\s*\(|benchmark\s*\(|waitfor\s+delay)/'],
        ['sqli', 'meta_tables', 4, '/\b(information_schema|pg_catalog|sqlite_master|sys\.objects|mysql\.user)\b/'],
        ['sqli', 'extract', 3, '/\b(extractvalue|updatexml|load_file|into\s+(out|dump)file)\s*\(?/'],
        ['xss', 'script_tag', 5, '/<\s*script\b/'],
        ['xss', 'event_handler', 4, '/<[^>]{0,200}\son[a-z]{3,20}\s*=/'],
        ['xss', 'js_uri', 4, '/\b(javascript|vbscript)\s*:/'],
        ['xss', 'dangerous_tag', 4, '/<\s*(iframe|object|embed|svg|math|meta|base|link)\b[^>]*(src|href|data|content|onload)/'],
        ['xss', 'dom_sink', 3, '/\b(document\.(cookie|write|domain)|window\.location|eval\s*\(|innerhtml\s*=)/'],
        ['traversal', 'dotdot', 5, '/(^|[\/\\\\])\.\.([\/\\\\]|$)/'],
        ['traversal', 'sensitive_file', 5, '/(\/etc\/(passwd|shadow|hosts)|\/proc\/self|\/windows\/win\.ini|boot\.ini|\.git\/|\.env\b|id_rsa|\.htpasswd)/'],
        ['traversal', 'null_byte', 5, '/\x00/'],
        ['cmdi', 'chained_strong', 5, '/[;|&`]\s*(wget|curl|nc|ncat|bash|sh|zsh|powershell|cmd(\.exe)?)\b(\s+[-\/\w.:]|\s*$|\s*[;|&])/'],
        ['cmdi', 'chained', 3, '/[;|&`]\s*(cat|ls|whoami|uname|rm|chmod|chown|nslookup|python[0-9.]*|perl|php|ruby)\b\s+[-\/\w.]/'],
        ['cmdi', 'subshell', 3, '/\$\([^)]*\)|`[^`]+`|\$\{[^}]*\}/'],
        ['cmdi', 'redirect_dev', 3, '/>\s*\/dev\/(tcp|udp|null)|\/bin\/(ba)?sh\b/'],
        ['ssti', 'template', 3, '/(\{\{[^}]{0,80}\}\}|<%[^%]{0,80}%>|\$\{[^}]{0,80}\})/'],
    ];

    /**
     * @param array{path?:string,query?:array<string,mixed>,json?:mixed,headers?:array<string,string>,max_values?:int} $in
     * @return array{score:int,findings:list<array{type:string,rule:string,weight:int,where:string}>}
     */
    public static function inspect(array $in): array
    {
        $findings = [];
        $budget = (int) ($in['max_values'] ?? 2000);
        if (isset($in['path'])) {
            self::scan((string) $in['path'], 'path', $findings);
        }
        self::walk($in['query'] ?? [], 'query', $findings, $budget, 0);
        self::walk($in['json'] ?? null, 'json', $findings, $budget, 0);
        $score = 0;
        $seen = [];
        foreach ($findings as $f) {
            $k = $f['type'] . ':' . $f['rule'];
            if (!isset($seen[$k])) {
                $seen[$k] = true;
                $score += $f['weight'];
            }
        }
        return ['score' => $score, 'findings' => $findings];
    }

    /** @param array{score:int} $result @param 'off'|'report'|'block' $mode @return 'allow'|'report'|'block' */
    public static function verdict(array $result, string $mode = 'report', int $threshold = self::DEFAULT_THRESHOLD): string
    {
        if ($mode === 'off' || $result['score'] < $threshold) {
            return 'allow';
        }
        return $mode === 'block' ? 'block' : 'report';
    }

    /** @param list<array<string,mixed>> $findings */
    private static function walk(mixed $v, string $where, array &$findings, int &$budget, int $depth): void
    {
        if ($budget <= 0 || $depth > 12) {
            return;
        }
        if (is_string($v)) {
            $budget--;
            self::scan($v, $where, $findings);
        } elseif (is_array($v)) {
            foreach ($v as $k => $x) {
                if (is_string($k)) {
                    $budget--;
                    self::scan($k, $where . '.<key>', $findings);
                }
                self::walk($x, $where . '.' . $k, $findings, $budget, $depth + 1);
            }
        } elseif ($v instanceof \stdClass) {
            self::walk((array) $v, $where, $findings, $budget, $depth);
        }
    }

    /** @param list<array<string,mixed>> $findings */
    private static function scan(string $s, string $where, array &$findings): void
    {
        if ($s === '') {
            return;
        }
        $s = substr($s, 0, 8192);
        $variants = [$s];
        $d = $s;
        for ($i = 0; $i < 2; $i++) {
            $n = rawurldecode(str_replace('+', ' ', $d));
            if ($n === $d) {
                break;
            }
            $d = $n;
            $variants[] = $d;
        }
        foreach ($variants as $t) {
            $t = strtolower(html_entity_decode($t, ENT_QUOTES | ENT_HTML5, 'UTF-8'));
            $t = preg_replace('/\/\*.*?\*\//s', ' ', $t) ?? $t;
            foreach (self::RULES as [$type, $rule, $weight, $re]) {
                if (preg_match($re, $t) === 1) {
                    foreach ($findings as $f) {
                        if ($f['where'] === $where && $f['rule'] === $rule) {
                            continue 2;
                        }
                    }
                    $findings[] = ['type' => $type, 'rule' => $rule, 'weight' => $weight, 'where' => $where];
                }
            }
        }
    }
}
