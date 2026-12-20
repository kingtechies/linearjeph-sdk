<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/** Just enough DER to turn JWK members into a PEM SubjectPublicKeyInfo. @internal */
final class Der
{
    public static function len(int $n): string
    {
        if ($n < 128) {
            return chr($n);
        }
        $b = ltrim(pack('N', $n), "\0");
        return chr(0x80 | strlen($b)) . $b;
    }

    public static function seq(string $body): string
    {
        return "\x30" . self::len(strlen($body)) . $body;
    }

    public static function int(string $unsigned): string
    {
        $v = ltrim($unsigned, "\0");
        if ($v === '' || (ord($v[0]) & 0x80)) {
            $v = "\0" . $v;
        }
        return "\x02" . self::len(strlen($v)) . $v;
    }

    public static function oid(string $bytes): string
    {
        return "\x06" . self::len(strlen($bytes)) . $bytes;
    }

    public static function null(): string
    {
        return "\x05\x00";
    }

    public static function bits(string $body): string
    {
        return "\x03" . self::len(strlen($body) + 1) . "\0" . $body;
    }

    public static function pem(string $der): string
    {
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }
}
