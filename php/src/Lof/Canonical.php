<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * Canonical JSON (contract section R): keys sorted recursively by code point, separators "," and ":" with no spaces,
 * UTF-8 with no escaping of non-ASCII, integers only. Floats are refused anywhere in the document.
 */
final class Canonical
{
    /** @param mixed $v decoded JSON: scalars, lists, assoc arrays or \stdClass objects @throws LofException on a float or an unsupported value */
    public static function encode(mixed $v): string
    {
        return self::enc($v, 0);
    }

    /** HMAC-SHA256 hex over the canonical form. */
    public static function hmac(string $key, mixed $v): string
    {
        return hash_hmac('sha256', self::encode($v), $key);
    }

    private static function enc(mixed $v, int $depth): string
    {
        if ($depth > 64) {
            throw new LofException('document is nested too deeply');
        }
        if ($v === null) {
            return 'null';
        }
        if (is_bool($v)) {
            return $v ? 'true' : 'false';
        }
        if (is_int($v)) {
            return (string) $v;
        }
        if (is_float($v)) {
            throw new LofException('canonical JSON allows integers only, found a float');
        }
        if (is_string($v)) {
            return json_encode($v, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_LINE_TERMINATORS | JSON_THROW_ON_ERROR);
        }
        if ($v instanceof \stdClass) {
            return self::obj((array) $v, $depth);
        }
        if (is_array($v)) {
            if ($v === [] || array_is_list($v)) {
                $out = [];
                foreach ($v as $x) {
                    $out[] = self::enc($x, $depth + 1);
                }
                return '[' . implode(',', $out) . ']';
            }
            return self::obj($v, $depth);
        }
        throw new LofException('value cannot be encoded as canonical JSON');
    }

    /** @param array<int|string,mixed> $o */
    private static function obj(array $o, int $depth): string
    {
        $map = [];
        foreach ($o as $k => $val) {
            $map[(string) $k] = $val;
        }
        $keys = array_keys($map);
        usort($keys, static fn ($a, $b) => strcmp((string) $a, (string) $b));
        $out = [];
        foreach ($keys as $k) {
            $out[] = self::enc((string) $k, $depth + 1) . ':' . self::enc($map[$k], $depth + 1);
        }
        return '{' . implode(',', $out) . '}';
    }
}
