<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * JWT verify and sign (RFC 7519 / 7515) with a strict algorithm allowlist.
 *
 *   $claims = Jwt::verify($token, $secret, ['algorithms' => ['HS256'], 'issuer' => 'https://id.example.ng', 'audience' => 'api']);
 *
 * Algorithms: HS256/384/512 (HMAC), RS256/384/512, ES256/384/512 (OpenSSL) and EdDSA (Ed25519 via ext-sodium, or the
 * raw key in a JWK / a PEM SubjectPublicKeyInfo). Rules that never bend:
 *  - `algorithms` is required, must not contain "none" and is matched case-sensitively against the header;
 *  - the key type must fit the algorithm: a PEM public key can never be used as an HMAC secret (alg/key confusion);
 *  - any `crit` header, JWE tokens, padded or non-URL-safe base64 and tokens over 8 KiB are refused;
 *  - `jku`, `x5u` and embedded `jwk` headers are ignored: keys only come from you.
 *
 * Keys: a string (PEM or HMAC secret), a JWK array, a JWKS array ({"keys": [...]}), a list of keys, or a map of kid to key.
 * With more than one key the token needs a `kid` header.
 */
final class Jwt
{
    public const MAX_TOKEN_BYTES = 8192;

    /** alg => [family, hash, size (EC only)] */
    private const ALGS = [
        'HS256' => ['hmac', 'sha256', 0], 'HS384' => ['hmac', 'sha384', 0], 'HS512' => ['hmac', 'sha512', 0],
        'RS256' => ['rsa', 'sha256', 0], 'RS384' => ['rsa', 'sha384', 0], 'RS512' => ['rsa', 'sha512', 0],
        'ES256' => ['ec', 'sha256', 32], 'ES384' => ['ec', 'sha384', 48], 'ES512' => ['ec', 'sha512', 66],
        'EdDSA' => ['okp', '', 0],
    ];
    private const CURVES = ['ES256' => 'prime256v1', 'ES384' => 'secp384r1', 'ES512' => 'secp521r1'];
    private const CRV = ['P-256' => 'prime256v1', 'P-384' => 'secp384r1', 'P-521' => 'secp521r1'];
    private const ED25519_SPKI_PREFIX = "\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";

    /**
     * Verifies $token and returns its claims.
     *
     * Options: algorithms (required list), issuer (string or list), audience (string or list), max_age (seconds since
     * iat), leeway (0..60 seconds, default 0), now (unix time, for tests), require_exp (default true), require (list of
     * claim names), min_secret_bytes (HMAC floor, default 16).
     *
     * @param array<string,mixed> $opts
     * @return array<string,mixed>
     * @throws JwtException when the token is not acceptable, LofException when the options are unsafe
     */
    public static function verify(string $token, mixed $keys, array $opts): array
    {
        return self::verifyFull($token, $keys, $opts)['claims'];
    }

    /** Like verify() but returns ['header' => ..., 'claims' => ...]. @param array<string,mixed> $opts @return array{header:array<string,mixed>,claims:array<string,mixed>} */
    public static function verifyFull(string $token, mixed $keys, array $opts): array
    {
        $allowed = self::allowlist($opts);
        $leeway = self::leeway($opts);
        $max = (int) ($opts['max_token_bytes'] ?? self::MAX_TOKEN_BYTES);
        if (strlen($token) > $max) {
            throw new JwtException('token is too large', 'jwt_too_large');
        }
        $parts = explode('.', $token);
        if (count($parts) !== 3 || $parts[0] === '' || $parts[1] === '') {
            throw new JwtException('token is not a compact JWS', 'jwt_malformed');
        }
        $header = self::json($parts[0], 'header');
        $claims = self::json($parts[1], 'payload');
        $sig = B64::dec($parts[2]);
        if ($sig === null && $parts[2] !== '') {
            throw new JwtException('signature is not base64url', 'jwt_malformed');
        }
        if (array_key_exists('crit', $header)) {
            throw new JwtException('crit headers are not supported', 'jwt_crit');
        }
        $alg = $header['alg'] ?? null;
        if (!is_string($alg) || strcasecmp($alg, 'none') === 0) {
            throw new JwtException('alg is missing or none', 'jwt_alg_not_allowed');
        }
        if (!in_array($alg, $allowed, true)) {
            throw new JwtException('alg is not allowed', 'jwt_alg_not_allowed');
        }
        $kid = $header['kid'] ?? null;
        if ($kid !== null && !is_string($kid)) {
            throw new JwtException('kid must be a string', 'jwt_malformed');
        }
        if ($sig === null) {
            throw new JwtException('token has no signature', 'jwt_malformed');
        }
        $key = self::pick(self::keys($keys, (int) ($opts['min_secret_bytes'] ?? 16)), $alg, $kid);
        if (!self::verifySig($alg, $key, $parts[0] . '.' . $parts[1], $sig)) {
            throw new JwtException('signature does not verify', 'jwt_bad_signature');
        }
        self::checkClaims($claims, $opts, $leeway);
        return ['header' => $header, 'claims' => $claims];
    }

    /**
     * Signs $claims. $key is an HMAC secret (HS*), a private PEM (RS*, ES*) or an Ed25519 seed / 64 byte secret key /
     * JWK with `d` (EdDSA). Adds typ=JWT and kid (when given in $header).
     *
     * @param array<string,mixed> $claims
     * @param array<string,mixed> $header extra header fields (kid); alg, typ=none and crit are refused
     */
    public static function sign(array $claims, mixed $key, string $alg = 'HS256', array $header = [], int $minSecretBytes = 16): string
    {
        if (!isset(self::ALGS[$alg])) {
            throw new LofException('unsupported alg');
        }
        foreach (['alg', 'crit', 'jku', 'x5u', 'jwk'] as $bad) {
            if (array_key_exists($bad, $header)) {
                throw new LofException("header $bad cannot be set");
            }
        }
        $h = ['alg' => $alg, 'typ' => 'JWT'] + $header;
        $enc = static fn (array $a): string => B64::enc(json_encode($a, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR));
        $input = $enc($h) . '.' . ($claims === [] ? B64::enc('{}') : $enc($claims));
        [$family, $hash, $size] = self::ALGS[$alg];
        switch ($family) {
            case 'hmac':
                if (!is_string($key) || str_starts_with(ltrim($key), '-----BEGIN') || strlen($key) < $minSecretBytes) {
                    throw new LofException('HMAC secret is missing, too short or looks like a PEM key');
                }
                $sig = hash_hmac($hash, $input, $key, true);
                break;
            case 'rsa':
            case 'ec':
                if (!is_string($key)) {
                    throw new LofException('a private PEM key is required');
                }
                $k = @openssl_pkey_get_private($key);
                if ($k === false) {
                    throw new LofException('cannot read the private key');
                }
                $d = openssl_pkey_get_details($k);
                if ($family === 'rsa' && ($d['type'] ?? -1) !== OPENSSL_KEYTYPE_RSA) {
                    throw new LofException('key type does not fit the algorithm');
                }
                if ($family === 'ec' && (($d['type'] ?? -1) !== OPENSSL_KEYTYPE_EC || ($d['ec']['curve_name'] ?? '') !== self::CURVES[$alg])) {
                    throw new LofException('key type does not fit the algorithm');
                }
                $der = '';
                if (!openssl_sign($input, $der, $k, $hash)) {
                    throw new LofException('could not sign');
                }
                $sig = $family === 'ec' ? self::derToJose($der, $size) : $der;
                break;
            default:
                $sk = self::okpSecret($key);
                $sig = sodium_crypto_sign_detached($input, $sk);
        }
        return $input . '.' . B64::enc($sig);
    }

    // ---- options ------------------------------------------------------------------------------------------------

    /** @param array<string,mixed> $opts @return list<string> */
    private static function allowlist(array $opts): array
    {
        $a = $opts['algorithms'] ?? null;
        if (!is_array($a) || $a === []) {
            throw new LofException('algorithms is required: list the algorithms you accept');
        }
        foreach ($a as $x) {
            if (!is_string($x) || strcasecmp($x, 'none') === 0 || !isset(self::ALGS[$x])) {
                throw new LofException('algorithms must be known JWS algorithms and never none');
            }
        }
        return array_values($a);
    }

    /** @param array<string,mixed> $opts */
    private static function leeway(array $opts): int
    {
        $l = $opts['leeway'] ?? 0;
        if (!is_int($l) || $l < 0 || $l > 60) {
            throw new LofException('leeway must be an integer from 0 to 60 seconds');
        }
        return $l;
    }

    /** @param array<string,mixed> $claims @param array<string,mixed> $opts */
    private static function checkClaims(array $claims, array $opts, int $leeway): void
    {
        $now = (int) ($opts['now'] ?? time());
        $num = static function (string $n) use ($claims): ?float {
            if (!array_key_exists($n, $claims)) {
                return null;
            }
            if (!is_int($claims[$n]) && !is_float($claims[$n])) {
                throw new JwtException("$n must be a number", 'jwt_claim');
            }
            return (float) $claims[$n];
        };
        $exp = $num('exp');
        $nbf = $num('nbf');
        $iat = $num('iat');
        if ($exp === null && ($opts['require_exp'] ?? true)) {
            throw new JwtException('token has no exp', 'jwt_claim');
        }
        if ($exp !== null && $now - $leeway >= $exp) {
            throw new JwtException('token has expired', 'jwt_expired');
        }
        if ($nbf !== null && $now + $leeway < $nbf) {
            throw new JwtException('token is not valid yet', 'jwt_claim');
        }
        if ($iat !== null && $now + $leeway < $iat) {
            throw new JwtException('token was issued in the future', 'jwt_claim');
        }
        if (isset($opts['max_age'])) {
            if ($iat === null) {
                throw new JwtException('max_age needs an iat claim', 'jwt_max_age');
            }
            if ($now - $iat > (int) $opts['max_age'] + $leeway) {
                throw new JwtException('token is older than max_age', 'jwt_max_age');
            }
        }
        if (isset($opts['issuer'])) {
            $want = (array) $opts['issuer'];
            if (!is_string($claims['iss'] ?? null) || !in_array($claims['iss'], $want, true)) {
                throw new JwtException('issuer does not match', 'jwt_claim');
            }
        }
        if (isset($opts['audience'])) {
            $want = (array) $opts['audience'];
            $have = $claims['aud'] ?? null;
            $have = is_string($have) ? [$have] : (is_array($have) ? $have : []);
            if (array_intersect($want, array_filter($have, 'is_string')) === []) {
                throw new JwtException('audience does not match', 'jwt_claim');
            }
        }
        foreach ((array) ($opts['require'] ?? []) as $name) {
            if (!array_key_exists((string) $name, $claims)) {
                throw new JwtException("claim $name is required", 'jwt_claim');
            }
        }
    }

    // ---- keys ---------------------------------------------------------------------------------------------------

    /**
     * @return list<array{kid:?string,kty:string,alg:?string,secret?:string,pem?:string,raw?:string,curve?:string,seed?:string}>
     */
    private static function keys(mixed $in, int $minSecret): array
    {
        $list = [];
        if (is_string($in) || (is_array($in) && isset($in['kty']))) {
            $list[] = self::key($in, null, $minSecret);
        } elseif (is_array($in) && isset($in['keys']) && is_array($in['keys'])) {
            foreach ($in['keys'] as $k) {
                $list[] = self::key($k, null, $minSecret);
            }
        } elseif (is_array($in) && $in !== []) {
            foreach ($in as $kid => $k) {
                if (is_array($k) && isset($k['key']) && !isset($k['kty'])) {
                    $list[] = self::key($k['key'], isset($k['kid']) ? (string) $k['kid'] : null, $minSecret);
                } else {
                    $list[] = self::key($k, is_string($kid) ? $kid : null, $minSecret);
                }
            }
        }
        if ($list === []) {
            throw new LofException('no verification keys given');
        }
        return $list;
    }

    /** @return array<string,mixed> */
    private static function key(mixed $k, ?string $kid, int $minSecret): array
    {
        if (is_string($k)) {
            if (str_starts_with(ltrim($k), '-----BEGIN')) {
                return self::pemKey($k, $kid);
            }
            if (strlen($k) < $minSecret) {
                throw new LofException('HMAC secret is too short');
            }
            return ['kid' => $kid, 'kty' => 'oct', 'alg' => null, 'secret' => $k];
        }
        if (!is_array($k) || !isset($k['kty']) || !is_string($k['kty'])) {
            throw new LofException('unsupported key');
        }
        $kid = isset($k['kid']) && is_string($k['kid']) ? $k['kid'] : $kid;
        $alg = isset($k['alg']) && is_string($k['alg']) ? $k['alg'] : null;
        if (isset($k['use']) && $k['use'] !== 'sig') {
            throw new LofException('key is not for signatures');
        }
        $b = static function (string $n) use ($k): string {
            $v = isset($k[$n]) && is_string($k[$n]) ? B64::dec($k[$n]) : null;
            if ($v === null) {
                throw new LofException("JWK member $n is missing or not base64url");
            }
            return $v;
        };
        switch ($k['kty']) {
            case 'oct':
                $s = $b('k');
                if (strlen($s) < $minSecret) {
                    throw new LofException('HMAC secret is too short');
                }
                return ['kid' => $kid, 'kty' => 'oct', 'alg' => $alg, 'secret' => $s];
            case 'RSA':
                $der = Der::seq(Der::seq(Der::oid("\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01") . Der::null()) . Der::bits(Der::seq(Der::int($b('n')) . Der::int($b('e')))));
                return ['kid' => $kid, 'kty' => 'RSA', 'alg' => $alg, 'pem' => Der::pem($der)];
            case 'EC':
                $crv = self::CRV[$k['crv'] ?? ''] ?? null;
                if ($crv === null) {
                    throw new LofException('unsupported EC curve');
                }
                $oid = ['prime256v1' => "\x2a\x86\x48\xce\x3d\x03\x01\x07", 'secp384r1' => "\x2b\x81\x04\x00\x22", 'secp521r1' => "\x2b\x81\x04\x00\x23"][$crv];
                $size = ['prime256v1' => 32, 'secp384r1' => 48, 'secp521r1' => 66][$crv];
                $x = $b('x');
                $y = $b('y');
                if (strlen($x) !== $size || strlen($y) !== $size) {
                    throw new LofException('EC coordinates have the wrong length');
                }
                $der = Der::seq(Der::seq(Der::oid("\x2a\x86\x48\xce\x3d\x02\x01") . Der::oid($oid)) . Der::bits("\x04" . $x . $y));
                return ['kid' => $kid, 'kty' => 'EC', 'alg' => $alg, 'pem' => Der::pem($der), 'curve' => $crv];
            case 'OKP':
                if (($k['crv'] ?? '') !== 'Ed25519') {
                    throw new LofException('only Ed25519 OKP keys are supported');
                }
                $x = $b('x');
                if (strlen($x) !== 32) {
                    throw new LofException('Ed25519 public key must be 32 bytes');
                }
                return ['kid' => $kid, 'kty' => 'OKP', 'alg' => $alg, 'raw' => $x];
        }
        throw new LofException('unsupported key type');
    }

    /** @return array<string,mixed> */
    private static function pemKey(string $pem, ?string $kid): array
    {
        // Ed25519 SPKI: a fixed 12 byte prefix and the 32 byte key. Read it directly, whatever OpenSSL builds support.
        if (preg_match('/-----BEGIN PUBLIC KEY-----(.+?)-----END PUBLIC KEY-----/s', $pem, $m)) {
            $der = base64_decode(preg_replace('/\s+/', '', $m[1]) ?? '', true);
            if (is_string($der) && strlen($der) === 44 && str_starts_with($der, self::ED25519_SPKI_PREFIX)) {
                return ['kid' => $kid, 'kty' => 'OKP', 'alg' => null, 'raw' => substr($der, 12)];
            }
        }
        $pub = @openssl_pkey_get_public($pem);
        if ($pub === false) {
            $priv = @openssl_pkey_get_private($pem);
            $d = $priv === false ? false : openssl_pkey_get_details($priv);
        } else {
            $d = openssl_pkey_get_details($pub);
        }
        if (!is_array($d)) {
            throw new LofException('cannot read the PEM key');
        }
        $type = $d['type'] ?? -1;
        if ($type === OPENSSL_KEYTYPE_RSA) {
            if (($d['bits'] ?? 0) < 2048) {
                throw new LofException('RSA keys under 2048 bits are refused');
            }
            return ['kid' => $kid, 'kty' => 'RSA', 'alg' => null, 'pem' => $d['key']];
        }
        if ($type === OPENSSL_KEYTYPE_EC) {
            return ['kid' => $kid, 'kty' => 'EC', 'alg' => null, 'pem' => $d['key'], 'curve' => (string) ($d['ec']['curve_name'] ?? '')];
        }
        throw new LofException('unsupported PEM key type');
    }

    /** @param list<array<string,mixed>> $keys @return array<string,mixed> */
    private static function pick(array $keys, string $alg, ?string $kid): array
    {
        $family = self::ALGS[$alg][0];
        $need = ['hmac' => 'oct', 'rsa' => 'RSA', 'ec' => 'EC', 'okp' => 'OKP'][$family];
        $named = array_filter($keys, static fn ($k) => $k['kid'] !== null) !== [];
        if ($kid !== null && $named) {
            $keys = array_values(array_filter($keys, static fn ($k) => $k['kid'] === $kid));
            if ($keys === []) {
                throw new JwtException('unknown kid', 'jwt_unknown_kid');
            }
        } elseif (count($keys) > 1) {
            throw new JwtException('kid is required when several keys are configured', 'jwt_unknown_kid');
        }
        $k = $keys[0];
        if ($k['kty'] !== $need || ($k['alg'] !== null && $k['alg'] !== $alg)) {
            throw new JwtException('key does not fit the algorithm', 'jwt_key_mismatch');
        }
        if ($family === 'ec' && ($k['curve'] ?? '') !== self::CURVES[$alg]) {
            throw new JwtException('key curve does not fit the algorithm', 'jwt_key_mismatch');
        }
        return $k;
    }

    /** @param array<string,mixed> $key */
    private static function verifySig(string $alg, array $key, string $input, string $sig): bool
    {
        [$family, $hash, $size] = self::ALGS[$alg];
        switch ($family) {
            case 'hmac':
                return hash_equals(hash_hmac($hash, $input, (string) $key['secret'], true), $sig);
            case 'rsa':
                return openssl_verify($input, $sig, (string) $key['pem'], $hash) === 1;
            case 'ec':
                if (strlen($sig) !== 2 * $size) {
                    return false;
                }
                return openssl_verify($input, self::joseToDer($sig), (string) $key['pem'], $hash) === 1;
            default:
                if (strlen($sig) !== 64) {
                    return false;
                }
                return sodium_crypto_sign_verify_detached($sig, $input, (string) $key['raw']);
        }
    }

    private static function okpSecret(mixed $key): string
    {
        if (is_array($key) && isset($key['d']) && is_string($key['d'])) {
            $key = B64::dec($key['d']);
        }
        if (!is_string($key)) {
            throw new LofException('an Ed25519 key is required');
        }
        if (strlen($key) === 32) {
            return sodium_crypto_sign_secretkey(sodium_crypto_sign_seed_keypair($key));
        }
        if (strlen($key) === 64) {
            return $key;
        }
        throw new LofException('an Ed25519 key is a 32 byte seed or a 64 byte secret key');
    }

    // ---- encoding -----------------------------------------------------------------------------------------------

    /** @return array<string,mixed> */
    private static function json(string $b64, string $what): array
    {
        $raw = B64::dec($b64);
        if ($raw === null) {
            throw new JwtException("$what is not base64url", 'jwt_malformed');
        }
        $v = json_decode($raw, true, 16);
        if (!is_array($v) || ($v !== [] && array_is_list($v))) {
            throw new JwtException("$what is not a JSON object", 'jwt_malformed');
        }
        return $v;
    }

    /** ECDSA DER (SEQUENCE of two INTEGERs) to the fixed-width R||S of JWS. */
    private static function derToJose(string $der, int $size): string
    {
        $o = 2;
        if (($der[1] ?? '') === "\x81") {
            $o = 3;
        }
        $rl = ord($der[$o + 1]);
        $r = substr($der, $o + 2, $rl);
        $o += 2 + $rl;
        $sl = ord($der[$o + 1]);
        $s = substr($der, $o + 2, $sl);
        return str_pad(ltrim($r, "\0"), $size, "\0", STR_PAD_LEFT) . str_pad(ltrim($s, "\0"), $size, "\0", STR_PAD_LEFT);
    }

    private static function joseToDer(string $sig): string
    {
        $h = intdiv(strlen($sig), 2);
        return Der::seq(Der::int(substr($sig, 0, $h)) . Der::int(substr($sig, $h)));
    }
}
