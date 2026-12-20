<?php
declare(strict_types=1);

namespace LinearJeph\Lof;

/**
 * The signed policy bundle (contract sections O and R). `signature = hex(HMAC-SHA256(bundle_key, canonical(bundle
 * without "signature")))`; the HMAC key is the UTF-8 bytes of the whole `lofbk_...` string.
 */
final class Bundle
{
    /** @throws LofException when $key is not a lofbk_ key */
    public static function checkKey(string $key): void
    {
        if (!preg_match('/\Alofbk_[A-Za-z0-9_-]{43}\z/', $key)) {
            throw new LofException('bundle key must be lofbk_ followed by 43 base64url characters');
        }
    }

    /**
     * Verifies a bundle and returns it as an array. Pass the raw JSON text when you can: decoding it into objects
     * keeps empty `{}` exact, which an already-decoded array cannot.
     *
     * @param string|array<string,mixed> $bundle
     * @return array<string,mixed>
     * @throws LofException when the signature is missing or wrong, or the bundle holds a float
     */
    public static function verify(string|array $bundle, string $key): array
    {
        self::checkKey($key);
        if (is_string($bundle)) {
            $obj = json_decode($bundle, false, 64);
            $assoc = json_decode($bundle, true, 64);
            if (!($obj instanceof \stdClass) || !is_array($assoc)) {
                throw new LofException('bundle is not a JSON object');
            }
            $sig = $obj->signature ?? null;
            unset($obj->signature);
            $body = $obj;
        } else {
            $assoc = $bundle;
            $sig = $bundle['signature'] ?? null;
            $body = $bundle;
            unset($body['signature']);
        }
        if (!is_string($sig) || !preg_match('/\A[0-9a-f]{64}\z/i', $sig)) {
            throw new LofException('bundle has no signature');
        }
        if (!hash_equals(Canonical::hmac($key, $body), strtolower($sig))) {
            throw new LofException('bundle signature does not verify');
        }
        return $assoc;
    }

    /** Signs a bundle (for tests and mock servers). @param array<string,mixed> $bundle @return array<string,mixed> */
    public static function sign(array $bundle, string $key): array
    {
        self::checkKey($key);
        unset($bundle['signature']);
        $bundle['signature'] = Canonical::hmac($key, $bundle);
        return $bundle;
    }
}
