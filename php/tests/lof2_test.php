<?php
declare(strict_types=1);

// LOF v2 tests (sections F, J, O, R and extras). Included by lof_test.php after the v1 tests; uses check/eq/section,
// $mk, $script, $reqs, $reset and $lofThrows from products_test.php. Cross-language vectors are read from
// docs/lof/vectors-v2*.json when present and skipped otherwise.

use LinearJeph\Lof\ApcuStore;
use LinearJeph\Lof\AuditApi;
use LinearJeph\Lof\B64;
use LinearJeph\Lof\Bundle;
use LinearJeph\Lof\BundleClient;
use LinearJeph\Lof\Canonical;
use LinearJeph\Lof\Cidr;
use LinearJeph\Lof\Csrf;
use LinearJeph\Lof\Guard;
use LinearJeph\Lof\Headers;
use LinearJeph\Lof\Idempotency;
use LinearJeph\Lof\Jwt;
use LinearJeph\Lof\JwtException;
use LinearJeph\Lof\Kobo;
use LinearJeph\Lof\LofException;
use LinearJeph\Lof\MemoryIdempotencyStore;
use LinearJeph\Lof\MemoryNonceStore;
use LinearJeph\Lof\MemoryRefreshStore;
use LinearJeph\Lof\Nonce;
use LinearJeph\Lof\Policy;
use LinearJeph\Lof\Redact;
use LinearJeph\Lof\Refresh;
use LinearJeph\Lof\RefreshReuseException;
use LinearJeph\Lof\RequestSigning;
use LinearJeph\Lof\Session;
use LinearJeph\Lof\Url;
use LinearJeph\Lof\VaultApi;
use LinearJeph\Lof\Waf;
use LinearJeph\Lof\WebhooksApi;
use LinearJeph\Products\ApiError;
use LinearJeph\Products\Client as LJ2;

/** @return string|null the class of the exception $fn throws, or null when it does not throw */
$thrown = static function (callable $fn): ?string {
    try {
        $fn();
    } catch (Throwable $e) {
        return get_class($e);
    }
    return null;
};
$b64 = static fn (string $s): string => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
$secret32 = str_repeat('k', 32);

// ---- shared vectors (skipped when the other agents have not merged them yet) ---------------------------------
$v2file = __DIR__ . '/../../../docs/lof/vectors-v2.json';
section('lof v2 shared vectors');
if (is_file($v2file)) {
    $v2 = json_decode((string) file_get_contents($v2file), true);
    check('vectors-v2.json parses', is_array($v2));
} else {
    echo "  skip vectors-v2.json not present\n";
}
if (!is_file(__DIR__ . '/../../../docs/lof/vectors-v2-firewall.json')) {
    echo "  skip vectors-v2-firewall.json not present\n";
}

// ---- canonical JSON, bundle signature (section R) ---------------------------------------------------------------
section('lof canonical json and bundle signature');
eq('canonical sorts keys recursively', Canonical::encode(['b' => 1, 'a' => [1, ['d' => null, 'c' => 'é']]]), '{"a":[1,{"c":"é","d":null}],"b":1}');
eq('canonical keeps non-ascii and slashes unescaped', Canonical::encode(['u' => 'a/b€']), '{"u":"a/b€"}');
eq('canonical escapes quotes and controls', Canonical::encode(["k\"" => "x\ny"]), '{"k\\"":"x\\ny"}');
eq('canonical empty object from stdClass', Canonical::encode(['r' => new stdClass(), 'l' => []]), '{"l":[],"r":{}}');
check('canonical refuses floats', $lofThrows(static fn () => Canonical::encode(['a' => 1.5])));
check('canonical refuses 1.0', $lofThrows(static fn () => Canonical::encode(['a' => 1.0])));
eq('canonical booleans and negatives', Canonical::encode(['t' => true, 'f' => false, 'n' => -5]), '{"f":false,"n":-5,"t":true}');
$bkey = 'lofbk_' . str_repeat('A', 43);
$unsigned = ['version' => 7, 'issued_at' => '2026-12-20T10:00:00Z', 'routes' => [['pattern' => '/api/**', 'methods' => ['POST'], 'rules' => ['waf' => 'block']]], 'intel' => ['tor_cidrs' => ['203.0.113.0/24']]];
$handCanonical = '{"intel":{"tor_cidrs":["203.0.113.0/24"]},"issued_at":"2026-12-20T10:00:00Z","routes":[{"methods":["POST"],"pattern":"/api/**","rules":{"waf":"block"}}],"version":7}';
$signed = Bundle::sign($unsigned, $bkey);
eq('bundle signature = HMAC-SHA256 over hand-written canonical form', $signed['signature'], hash_hmac('sha256', $handCanonical, $bkey));
eq('bundle verify returns the bundle', Bundle::verify($signed, $bkey)['version'], 7);
$tampered = $signed;
$tampered['routes'][0]['rules']['waf'] = 'off';
check('tampered bundle fails', $lofThrows(static fn () => Bundle::verify($tampered, $bkey)));
check('wrong key fails', $lofThrows(static fn () => Bundle::verify($signed, 'lofbk_' . str_repeat('B', 43))));
check('bad key format refused', $lofThrows(static fn () => Bundle::verify($signed, 'lofbk_short')));
check('missing signature fails', $lofThrows(static fn () => Bundle::verify($unsigned, $bkey)));
$rawWithEmpty = '{"version":1,"routes":[{"pattern":"/x","rules":{}}],"issued_at":"t"}';
$sigEmpty = hash_hmac('sha256', '{"issued_at":"t","routes":[{"pattern":"/x","rules":{}}],"version":1}', $bkey);
eq('raw JSON text keeps empty objects exact', Bundle::verify(substr($rawWithEmpty, 0, -1) . ',"signature":"' . $sigEmpty . '"}', $bkey)['version'], 1);
check('float inside a bundle is refused', $lofThrows(static fn () => Bundle::verify(['a' => 1.5, 'signature' => str_repeat('a', 64)], $bkey)));

// ---- JWT (section J) ---------------------------------------------------------------------------------------------
section('lof jwt');
// RFC 7515 appendix A.1 (HS256) as an external vector
$rfcKey = B64::dec('AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow');
$rfcTok = 'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
eq('RFC 7515 A.1 HS256 verifies', Jwt::verify($rfcTok, $rfcKey, ['algorithms' => ['HS256'], 'now' => 1300819000])['iss'], 'joe');
check('RFC 7515 A.1 expired later', $thrown(static fn () => Jwt::verify($rfcTok, $rfcKey, ['algorithms' => ['HS256'], 'now' => 1300820000])) === JwtException::class);
$now = 1_800_000_000;
$tok = Jwt::sign(['sub' => 'u1', 'iss' => 'https://id.example.ng', 'aud' => ['api', 'web'], 'iat' => $now - 10, 'exp' => $now + 300], $secret32, 'HS256', ['kid' => 'k1']);
$base = ['algorithms' => ['HS256'], 'now' => $now];
eq('hs256 sign and verify', Jwt::verify($tok, $secret32, $base)['sub'], 'u1');
eq('header kid is carried', Jwt::verifyFull($tok, ['k1' => $secret32], $base)['header']['kid'], 'k1');
eq('issuer and audience accepted', Jwt::verify($tok, $secret32, $base + ['issuer' => 'https://id.example.ng', 'audience' => 'web'])['sub'], 'u1');
check('wrong issuer refused', $thrown(static fn () => Jwt::verify($tok, $secret32, $base + ['issuer' => 'https://evil.example'])) === JwtException::class);
check('wrong audience refused', $thrown(static fn () => Jwt::verify($tok, $secret32, $base + ['audience' => 'admin'])) === JwtException::class);
check('wrong secret refused', $thrown(static fn () => Jwt::verify($tok, str_repeat('z', 32), $base)) === JwtException::class);
check('expired refused', $thrown(static fn () => Jwt::verify($tok, $secret32, ['algorithms' => ['HS256'], 'now' => $now + 301])) === JwtException::class);
eq('leeway lets a just-expired token through', Jwt::verify($tok, $secret32, ['algorithms' => ['HS256'], 'now' => $now + 310, 'leeway' => 30])['sub'], 'u1');
check('leeway over 60 is a config error', $thrown(static fn () => Jwt::verify($tok, $secret32, $base + ['leeway' => 61])) === LofException::class);
check('max_age refuses an old token', $thrown(static fn () => Jwt::verify($tok, $secret32, $base + ['max_age' => 5])) === JwtException::class);
check('not-before in the future refused', $thrown(static fn () => Jwt::verify(Jwt::sign(['exp' => $now + 99, 'nbf' => $now + 50], $secret32), $secret32, $base)) === JwtException::class);
check('token without exp refused by default', $thrown(static fn () => Jwt::verify(Jwt::sign(['sub' => 'x'], $secret32), $secret32, $base)) === JwtException::class);
eq('require_exp=false accepts it', Jwt::verify(Jwt::sign(['sub' => 'x'], $secret32), $secret32, $base + ['require_exp' => false])['sub'], 'x');
check('missing algorithms option is a config error', $thrown(static fn () => Jwt::verify($tok, $secret32, ['now' => $now])) === LofException::class);
check('allowlist containing none is a config error', $thrown(static fn () => Jwt::verify($tok, $secret32, ['algorithms' => ['none', 'HS256']])) === LofException::class);
check('allowlist containing None is a config error', $thrown(static fn () => Jwt::verify($tok, $secret32, ['algorithms' => ['None']])) === LofException::class);
[$h, $p] = explode('.', $tok);
foreach (['none', 'None', 'NONE'] as $a) {
    $forged = $b64('{"alg":"' . $a . '","typ":"JWT"}') . '.' . $p . '.';
    check("alg $a token refused", $thrown(static fn () => Jwt::verify($forged, $secret32, $base)) === JwtException::class);
}
check('alg not in the allowlist refused', $thrown(static fn () => Jwt::verify($tok, $secret32, ['algorithms' => ['HS512'], 'now' => $now])) === JwtException::class);
$crit = $b64('{"alg":"HS256","crit":["exp"],"exp":1}') . '.' . $p;
check('crit header refused even with a good signature', $thrown(static fn () => Jwt::verify($crit . '.' . $b64(hash_hmac('sha256', $crit, $secret32, true)), $secret32, $base)) === JwtException::class);
check('padded base64 refused', $thrown(static fn () => Jwt::verify($h . '=.' . $p . '.' . explode('.', $tok)[2], $secret32, $base)) === JwtException::class);
check('four part token refused', $thrown(static fn () => Jwt::verify($tok . '.x', $secret32, $base)) === JwtException::class);
check('oversized token refused', $thrown(static fn () => Jwt::verify($h . '.' . $b64(json_encode(['pad' => str_repeat('a', 9000), 'exp' => $now + 1])) . '.' . explode('.', $tok)[2], $secret32, $base)) === JwtException::class);
check('short HMAC secret refused', $thrown(static fn () => Jwt::verify($tok, 'short', $base)) === LofException::class);
check('payload tamper refused', $thrown(static fn () => Jwt::verify($h . '.' . $b64('{"sub":"admin","exp":' . ($now + 99) . '}') . '.' . explode('.', $tok)[2], $secret32, $base)) === JwtException::class);
// kid rotation
$k2 = str_repeat('n', 32);
$tok2 = Jwt::sign(['exp' => $now + 60], $k2, 'HS256', ['kid' => 'new']);
$ring = ['old' => $secret32, 'new' => $k2];
eq('kid picks the new key', array_keys(Jwt::verify($tok2, $ring, $base)), ['exp']);
eq('kid picks the old key', Jwt::verify(Jwt::sign(['exp' => $now + 60, 'sub' => 'old'], $secret32, 'HS256', ['kid' => 'old']), $ring, $base)['sub'], 'old');
check('unknown kid refused', $thrown(static fn () => Jwt::verify(Jwt::sign(['exp' => $now + 60], $k2, 'HS256', ['kid' => 'zzz']), $ring, $base)) === JwtException::class);
check('no kid with two keys refused', $thrown(static fn () => Jwt::verify(Jwt::sign(['exp' => $now + 60], $k2), $ring, $base)) === JwtException::class);
check('kid pointing at the wrong key fails the signature', $thrown(static fn () => Jwt::verify(Jwt::sign(['exp' => $now + 60], $k2, 'HS256', ['kid' => 'old']), $ring, $base)) === JwtException::class);
// asymmetric
$ec = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
openssl_pkey_export($ec, $ecPriv);
$ecPub = openssl_pkey_get_details($ec)['key'];
$ecd = openssl_pkey_get_details($ec)['ec'];
$pad = static fn (string $v): string => str_pad($v, 32, "\0", STR_PAD_LEFT);   // OpenSSL drops leading zero bytes; a JWK (RFC 7518) keeps them
$es = Jwt::sign(['exp' => $now + 60, 'sub' => 'ec'], $ecPriv, 'ES256');
eq('es256 sign and verify (PEM)', Jwt::verify($es, $ecPub, ['algorithms' => ['ES256'], 'now' => $now])['sub'], 'ec');
eq('es256 signature is 64 raw bytes', strlen((string) B64::dec(explode('.', $es)[2])), 64);
eq('es256 verifies with a JWK', Jwt::verify($es, ['kty' => 'EC', 'crv' => 'P-256', 'x' => $b64($pad($ecd['x'])), 'y' => $b64($pad($ecd['y']))], ['algorithms' => ['ES256'], 'now' => $now])['sub'], 'ec');
check('es256 token refused when only HS256 allowed', $thrown(static fn () => Jwt::verify($es, $ecPub, ['algorithms' => ['HS256'], 'now' => $now])) === JwtException::class);
$rsa = openssl_pkey_new(['private_key_bits' => 2048]);
openssl_pkey_export($rsa, $rsaPriv);
$rsaD = openssl_pkey_get_details($rsa);
$rs = Jwt::sign(['exp' => $now + 60, 'sub' => 'rsa'], $rsaPriv, 'RS256', ['kid' => 'r1']);
eq('rs256 sign and verify', Jwt::verify($rs, $rsaD['key'], ['algorithms' => ['RS256'], 'now' => $now])['sub'], 'rsa');
$jwks = ['keys' => [['kty' => 'RSA', 'kid' => 'r1', 'use' => 'sig', 'alg' => 'RS256', 'n' => $b64($rsaD['rsa']['n']), 'e' => $b64($rsaD['rsa']['e'])]]];
eq('rs256 verifies against a JWKS', Jwt::verify($rs, $jwks, ['algorithms' => ['RS256'], 'now' => $now])['sub'], 'rsa');
// alg/key confusion: attacker signs HS256 using the RSA public key text as the HMAC secret
$confH = $b64('{"alg":"HS256","typ":"JWT"}') . '.' . $b64(json_encode(['exp' => $now + 60, 'sub' => 'admin']));
$confused = $confH . '.' . $b64(hash_hmac('sha256', $confH, $rsaD['key'], true));
check('alg/key confusion: HS256 with a PEM public key refused', $thrown(static fn () => Jwt::verify($confused, $rsaD['key'], ['algorithms' => ['HS256', 'RS256'], 'now' => $now])) === JwtException::class);
check('RS256 key cannot verify an ES256 token', $thrown(static fn () => Jwt::verify($es, $rsaD['key'], ['algorithms' => ['ES256'], 'now' => $now])) === JwtException::class);
check('JWKS key alg mismatch refused', $thrown(static fn () => Jwt::verify($rs, ['keys' => [['kty' => 'RSA', 'alg' => 'RS512', 'n' => $b64($rsaD['rsa']['n']), 'e' => $b64($rsaD['rsa']['e'])]]], ['algorithms' => ['RS256'], 'now' => $now])) === JwtException::class);
check('signing HS256 with a PEM key refused', $lofThrows(static fn () => Jwt::sign(['exp' => 1], $rsaD['key'], 'HS256')));
if (function_exists('sodium_crypto_sign_keypair')) {
    $kp = sodium_crypto_sign_keypair();
    $ed = Jwt::sign(['exp' => $now + 60, 'sub' => 'ed'], sodium_crypto_sign_secretkey($kp), 'EdDSA');
    $edJwk = ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => $b64(sodium_crypto_sign_publickey($kp))];
    eq('eddsa sign and verify (JWK)', Jwt::verify($ed, $edJwk, ['algorithms' => ['EdDSA'], 'now' => $now])['sub'], 'ed');
    $edPem = "-----BEGIN PUBLIC KEY-----\n" . base64_encode("\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00" . sodium_crypto_sign_publickey($kp)) . "\n-----END PUBLIC KEY-----\n";
    eq('eddsa verifies with a SPKI PEM', Jwt::verify($ed, $edPem, ['algorithms' => ['EdDSA'], 'now' => $now])['sub'], 'ed');
    check('eddsa token refused for another key', $thrown(static fn () => Jwt::verify($ed, ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => $b64(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair()))], ['algorithms' => ['EdDSA'], 'now' => $now])) === JwtException::class);
}

// ---- sessions, cookies, refresh rotation, CSRF, nonces, request signing ----------------------------------------
section('lof session, refresh, csrf, replay');
$sess = Session::sign('user:42', $secret32, 3600, 1000);
eq('session round trip', Session::verify($sess, $secret32, 2000), 'user:42');
eq('session expires', Session::verify($sess, $secret32, 5000), null);
eq('session wrong secret', Session::verify($sess, str_repeat('q', 32), 2000), null);
$parts = explode('.', $sess);
$parts[1] = $b64('user:1');
eq('session tamper detected', Session::verify(implode('.', $parts), $secret32, 2000), null);
eq('session garbage is null', Session::verify('nope', $secret32, 2000), null);
eq('session secret rotation verifies old', Session::verify($sess, [str_repeat('n', 32), $secret32], 2000), 'user:42');
check('short session secret refused', $lofThrows(static fn () => Session::sign('x', 'short', 10)));
eq('cookie defaults', Session::cookie('sid', 'abc'), 'sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax');
eq('__Host- forces path and secure', Session::cookie('__Host-sid', 'abc', ['secure' => false, 'path' => '/x', 'max_age' => 60]), '__Host-sid=abc; Path=/; Max-Age=60; Secure; HttpOnly; SameSite=Lax');
check('__Host- with Domain refused', $lofThrows(static fn () => Session::cookie('__Host-sid', 'a', ['domain' => 'example.ng'])));
check('SameSite=None implies Secure', str_contains(Session::cookie('s', 'a', ['same_site' => 'none', 'secure' => false]), '; Secure'));
check('cookie value with semicolon refused', $lofThrows(static fn () => Session::cookie('s', 'a;b')));
check('cookie bad samesite refused', $lofThrows(static fn () => Session::cookie('s', 'a', ['same_site' => 'sometimes'])));

$store = new MemoryRefreshStore();
$r1 = Refresh::issue($store, null, 1000, 100);
$r2 = Refresh::rotate($r1['token'], $store, 1000, 200);
eq('rotation keeps the family', $r2['family'], $r1['family']);
check('rotation issues a new token', $r2['token'] !== $r1['token']);
$r3 = Refresh::rotate($r2['token'], $store, 1000, 300);
check('reuse of an old token throws RefreshReuseException', $thrown(static fn () => Refresh::rotate($r1['token'], $store, 1000, 400)) === RefreshReuseException::class);
check('reuse revokes the whole family (newest token now dead)', $thrown(static fn () => Refresh::rotate($r3['token'], $store, 1000, 500)) === LofException::class);
check('family is marked revoked', $store->isRevoked($r1['family']));
check('unknown refresh token refused', $lofThrows(static fn () => Refresh::rotate('lofr1.abcdabcd.zzz', $store)));
$s2 = new MemoryRefreshStore();
$e1 = Refresh::issue($s2, null, 10, 100);
check('expired refresh token refused', $lofThrows(static fn () => Refresh::rotate($e1['token'], $s2, 10, 200)));
$o1 = Refresh::issue($s2, null, 1000, 100);
Refresh::revoke($o1['token'], $s2);
check('revoked family cannot rotate', $lofThrows(static fn () => Refresh::rotate($o1['token'], $s2, 1000, 120)));
check('refresh store keeps hashes only', $s2->find($o1['token']) === null);

$csrf = Csrf::issue('sess-1', $secret32);
check('csrf verifies for its session', Csrf::verify('sess-1', $secret32, $csrf));
check('csrf fails for another session', !Csrf::verify('sess-2', $secret32, $csrf));
check('csrf fails for another secret', !Csrf::verify('sess-1', str_repeat('x', 32), $csrf));
check('csrf tamper fails', !Csrf::verify('sess-1', $secret32, substr($csrf, 0, -2) . 'AA'));
check('csrf double submit needs equal values', !Csrf::verifyDoubleSubmit('sess-1', $secret32, $csrf, Csrf::issue('sess-1', $secret32)));
check('csrf double submit ok', Csrf::verifyDoubleSubmit('sess-1', $secret32, $csrf, $csrf));
check('csrf safe methods', Csrf::isSafeMethod('get') && !Csrf::isSafeMethod('POST'));

$ns = new MemoryNonceStore(static fn () => 1000);
check('nonce first use is fresh', Nonce::check($ns, 'abc', 60));
check('nonce replay refused', !Nonce::check($ns, 'abc', 60));
$clock = 1000;
$ns2 = new MemoryNonceStore(static function () use (&$clock) { return $clock; });
Nonce::check($ns2, 'n1', 10);
$clock = 1011;
check('nonce is fresh again after its ttl', Nonce::check($ns2, 'n1', 10));
check('empty nonce refused', $lofThrows(static fn () => Nonce::check($ns, '')));
$sig = RequestSigning::sign('post', '/internal/payout?x=1', '{"a":1}', $secret32, 5000);
check('request signature verifies', RequestSigning::verify($secret32, 'POST', '/internal/payout?x=1', '{"a":1}', $sig, 5100));
check('request signature: body tamper', !RequestSigning::verify($secret32, 'POST', '/internal/payout?x=1', '{"a":2}', $sig, 5100));
check('request signature: path tamper', !RequestSigning::verify($secret32, 'POST', '/internal/payout?x=2', '{"a":1}', $sig, 5100));
check('request signature: method tamper', !RequestSigning::verify($secret32, 'PUT', '/internal/payout?x=1', '{"a":1}', $sig, 5100));
check('request signature: stale timestamp', !RequestSigning::verify($secret32, 'POST', '/internal/payout?x=1', '{"a":1}', $sig, 9000));
check('request signature: wrong secret', !RequestSigning::verify(str_repeat('z', 32), 'POST', '/internal/payout?x=1', '{"a":1}', $sig, 5100));
$nstore = new MemoryNonceStore(static fn () => 5100);
check('request replay: first accepted', RequestSigning::verify($secret32, 'POST', '/internal/payout?x=1', '{"a":1}', $sig, 5100, 300, $nstore));
check('request replay: second refused', !RequestSigning::verify($secret32, 'POST', '/internal/payout?x=1', '{"a":1}', $sig, 5100, 300, $nstore));
check('request headers are case-insensitive', RequestSigning::verify($secret32, 'POST', '/internal/payout?x=1', '{"a":1}', array_change_key_case($sig, CASE_UPPER), 5100));

// ---- headers, WAF, SSRF, redirects -----------------------------------------------------------------------------
section('lof headers, waf, ssrf and redirects');
$sh = Headers::secure(['nonce' => 'abcdefghijklmnop12345678']);
check('csp carries the nonce', str_contains($sh['headers']['Content-Security-Policy'], "'nonce-abcdefghijklmnop12345678'"));
check('csp locks object-src, base-uri and framing', str_contains($sh['headers']['Content-Security-Policy'], "object-src 'none'") && str_contains($sh['headers']['Content-Security-Policy'], "base-uri 'none'") && str_contains($sh['headers']['Content-Security-Policy'], "frame-ancestors 'none'"));
check('hsts for two years with subdomains', str_contains($sh['headers']['Strict-Transport-Security'], 'max-age=63072000; includeSubDomains'));
check('nosniff, referrer, frame and permissions headers', $sh['headers']['X-Content-Type-Options'] === 'nosniff' && isset($sh['headers']['Referrer-Policy'], $sh['headers']['Permissions-Policy']) && $sh['headers']['X-Frame-Options'] === 'DENY');
check('random nonce differs per call', Headers::secure()['nonce'] !== Headers::secure()['nonce']);
check('csp can be turned off', !isset(Headers::secure(['csp' => false])['headers']['Content-Security-Policy']));
check('header injection refused', $lofThrows(static fn () => Headers::secure(['extra' => ['X-A' => "a\r\nSet-Cookie: x=1"]])));
check('short csp nonce refused', $lofThrows(static fn () => Headers::secure(['nonce' => 'short'])));
check('report-only csp name', isset(Headers::secure(['report_only' => true])['headers']['Content-Security-Policy-Report-Only']));

eq('waf: clean request scores 0', Waf::inspect(['path' => '/api/transfers', 'query' => ['page' => '2', 'q' => 'school fees for Ada'], 'json' => ['note' => 'Thanks; I will call you', 'amount_kobo' => 5000]])['score'], 0);
check('waf: union select', Waf::inspect(['query' => ['id' => '1 UNION SELECT username,password FROM users']])['score'] >= 5);
check('waf: quoted tautology', Waf::inspect(['query' => ['u' => "admin' OR '1'='1"]])['score'] >= 5);
check('waf: numeric tautology', Waf::inspect(['query' => ['id' => '1 or 1=1']])['score'] >= 5);
check('waf: stacked drop table', Waf::inspect(['query' => ['q' => '1; DROP TABLE users']])['score'] >= 5);
check('waf: sleep injection', Waf::inspect(['query' => ['q' => '1 and sleep(5)']])['score'] >= 5);
check('waf: script tag in json', Waf::inspect(['json' => ['bio' => ['x' => '<script>alert(1)</script>']]])['score'] >= 5);
check('waf: onerror handler', Waf::inspect(['query' => ['q' => '<img src=x onerror=alert(1)>']])['score'] >= 4);
check('waf: javascript uri', Waf::inspect(['query' => ['u' => 'javascript:alert(1)']])['score'] >= 4);
check('waf: path traversal', Waf::inspect(['query' => ['f' => '../../etc/passwd']])['score'] >= 5);
check('waf: encoded traversal', Waf::inspect(['query' => ['f' => '%2e%2e%2f%2e%2e%2fetc%2fpasswd']])['score'] >= 5);
check('waf: double encoded traversal', Waf::inspect(['query' => ['f' => '%252e%252e%252f']])['score'] >= 5);
check('waf: command injection', Waf::inspect(['query' => ['host' => '8.8.8.8; cat /etc/passwd']])['score'] >= 5);
check('waf: pipe to shell', Waf::inspect(['query' => ['u' => 'x | bash -i']])['score'] >= 5);
check('waf: subshell', Waf::inspect(['query' => ['n' => '$(whoami)']])['score'] >= 3);
check('waf: path itself is inspected', Waf::inspect(['path' => '/files/../../etc/passwd'])['score'] >= 5);
check('waf: findings name the place', Waf::inspect(['query' => ['q' => '<script>']])['findings'][0]['where'] === 'query.q');
eq('waf verdict allow below threshold', Waf::verdict(['score' => 3], 'block'), 'allow');
eq('waf verdict block in block mode', Waf::verdict(['score' => 9], 'block'), 'block');
eq('waf verdict report in report mode', Waf::verdict(['score' => 9], 'report'), 'report');
eq('waf verdict off', Waf::verdict(['score' => 99], 'off'), 'allow');

$pub = static fn (string $h): array => ['93.184.216.34'];
eq('ssrf: public https passes', Url::safeOutbound('https://api.partner.ng/hook?x=1', ['resolver' => $pub])['ip'], '93.184.216.34');
eq('ssrf: result is pinned to the resolved ip', Url::safeOutbound('https://api.partner.ng/', ['resolver' => $pub])['ips'], ['93.184.216.34']);
foreach ([
    'http://api.partner.ng/' => 'http scheme',
    'ftp://api.partner.ng/' => 'ftp scheme',
    'https://localhost/' => 'localhost',
    'https://127.0.0.1/' => 'loopback literal',
    'https://169.254.169.254/latest/meta-data/' => 'cloud metadata',
    'https://10.0.0.5/' => '10/8',
    'https://172.16.0.1/' => '172.16/12',
    'https://192.168.1.1/' => '192.168/16',
    'https://100.64.0.1/' => 'carrier grade nat',
    'https://[::1]/' => 'ipv6 loopback',
    'https://[::ffff:127.0.0.1]/' => 'ipv4-mapped loopback',
    'https://[fe80::1]/' => 'ipv6 link-local',
    'https://[fd00:ec2::254]/' => 'ipv6 unique local (aws metadata)',
    'https://2130706433/' => 'decimal loopback',
    'https://0x7f.0.0.1/' => 'hex loopback',
    'https://017700000001/' => 'octal loopback',
    'https://127.1/' => 'short loopback',
    'https://user:pw@api.partner.ng/' => 'credentials',
    'https://metadata.google.internal/' => 'internal name',
    'https://redis/' => 'single label host',
    'https://api.partner.ng:99999@evil.ng/' => 'userinfo trick',
    "https://api.partner.ng/\r\nHost: evil" => 'crlf',
    'https://0.0.0.0/' => 'unspecified',
] as $u => $why) {
    check("ssrf refuses $why", $lofThrows(static fn () => Url::safeOutbound($u, ['resolver' => $pub])));
}
check('ssrf refuses a name that resolves to a private ip', $lofThrows(static fn () => Url::safeOutbound('https://rebind.example.ng/', ['resolver' => static fn () => ['10.1.2.3']])));
check('ssrf refuses when any resolved ip is private', $lofThrows(static fn () => Url::safeOutbound('https://rebind.example.ng/', ['resolver' => static fn () => ['93.184.216.34', '127.0.0.1']])));
check('ssrf refuses an unresolvable name', $lofThrows(static fn () => Url::safeOutbound('https://nothing.example.ng/', ['resolver' => static fn () => []])));
check('ssrf port allowlist', $lofThrows(static fn () => Url::safeOutbound('https://api.partner.ng:8443/', ['resolver' => $pub, 'ports' => [443]])));
eq('ssrf allows http when configured', Url::safeOutbound('http://api.partner.ng/', ['resolver' => $pub, 'schemes' => ['http', 'https']])['scheme'], 'http');
check('isPublicIp', Url::isPublicIp('8.8.8.8') && Url::isPublicIp('2606:4700:4700::1111') && !Url::isPublicIp('192.0.2.1') && !Url::isPublicIp('::ffff:10.0.0.1') && !Url::isPublicIp('not an ip'));
$allowed = ['app.example.ng', '*.example.ng'];
eq('redirect: relative path kept', Url::safeRedirect('/orders?id=1', $allowed), '/orders?id=1');
eq('redirect: protocol-relative refused', Url::safeRedirect('//evil.com/x', $allowed), '/');
eq('redirect: slash-backslash refused', Url::safeRedirect('/\\evil.com', $allowed), '/');
eq('redirect: allowed host kept', Url::safeRedirect('https://app.example.ng/home', $allowed), 'https://app.example.ng/home');
eq('redirect: wildcard subdomain kept', Url::safeRedirect('https://pay.example.ng/x', $allowed), 'https://pay.example.ng/x');
eq('redirect: other host refused', Url::safeRedirect('https://evil.com/', $allowed, '/home'), '/home');
eq('redirect: look-alike suffix refused', Url::safeRedirect('https://app.example.ng.evil.com/', $allowed), '/');
eq('redirect: bare wildcard domain is not matched', Url::safeRedirect('https://example.ng/', ['*.example.ng']), '/');
eq('redirect: javascript uri refused', Url::safeRedirect('javascript:alert(1)', $allowed), '/');
eq('redirect: credentials refused', Url::safeRedirect('https://app.example.ng@evil.com/', $allowed), '/');
eq('redirect: encoded backslash refused', Url::safeRedirect('/%5cevil.com', $allowed), '/');
eq('redirect: newline refused', Url::safeRedirect("/ok\r\nSet-Cookie: x", $allowed), '/');
eq('redirect: empty uses the default', Url::safeRedirect('', $allowed, '/dash'), '/dash');
check('cidr basics', Cidr::contains('10.0.0.0/8', '10.2.3.4') && !Cidr::contains('10.0.0.0/8', '11.0.0.1') && Cidr::contains('2001:db8::/32', '2001:db8:1::1') && Cidr::contains('1.2.3.4', '1.2.3.4') && Cidr::contains('10.0.0.0/8', '::ffff:10.1.1.1') && !Cidr::contains('10.0.0.0/33', '10.0.0.1') && Cidr::contains('192.168.1.128/25', '192.168.1.200') && !Cidr::contains('192.168.1.128/25', '192.168.1.5'));

// ---- policy bundle evaluation (sections O and R) ---------------------------------------------------------------
section('lof policy bundle');
$routes = [
    ['id' => 1, 'pattern' => '/api/transfers/*', 'methods' => ['POST', 'PUT'], 'rules' => ['ip_deny' => ['198.51.100.0/24'], 'country_deny' => ['KP'], 'asn_deny' => [64500], 'block_tor' => true, 'assess_event' => 'transfer', 'max_body_kb' => 4]],
    ['id' => 2, 'pattern' => '/admin/**', 'rules' => ['ip_allow' => ['10.0.0.0/8', '203.0.113.7'], 'hours' => ['tz' => 'Africa/Lagos', 'allow' => [['08:00', '18:00']]]]],
    ['id' => 3, 'pattern' => '/login', 'rules' => ['bots' => 'block', 'ai_agents' => 'challenge', 'rate' => ['per_ip' => 3, 'window_s' => 60], 'require_challenge' => true, 'waf' => 'block', 'country_allow' => ['NG', 'GH']]],
    ['id' => 4, 'pattern' => '/api/**', 'rules' => ['block_datacenter' => true]],
];
$bundle = ['version' => 3, 'routes' => $routes, 'intel' => ['tor_cidrs' => ['185.220.101.0/24'], 'datacenter_cidrs_compact' => '3.0.0.0/8,34.64.0.0/10', 'indicators' => [['type' => 'ip', 'value' => '45.9.9.9', 'expires_at' => 5000], ['type' => 'cidr', 'value' => '45.10.0.0/16']]],
    'bans' => [['kind' => 'country', 'value' => 'RU', 'action' => 'block', 'scope' => 'app'], ['kind' => 'device', 'value' => 'dev-bad', 'action' => 'challenge'], ['kind' => 'user_agent', 'value' => 'evil-scraper*', 'action' => 'block'], ['kind' => 'account', 'value' => 'acct-9', 'action' => 'step_up'], ['kind' => 'ip', 'value' => '9.9.9.9', 'action' => 'block', 'expires_at' => 100], ['kind' => 'asn', 'value' => '64511', 'action' => 'block', 'scope' => ['routes' => [3]]]],
    'allow' => [['kind' => 'ip', 'value' => '203.0.113.99']]];
$ev = static fn (array $r) => Policy::evaluate($bundle, $r + ['method' => 'GET', 'path' => '/', 'ip' => '102.89.33.7', 'now' => 1000]);
eq('match: * is one segment', Policy::matchRoute($routes, 'POST', '/api/transfers/abc')['pattern'], '/api/transfers/*');
eq('match: * does not cross segments', Policy::matchRoute($routes, 'POST', '/api/transfers/a/b')['pattern'], '/api/**');
eq('match: ** takes the remainder', Policy::matchRoute($routes, 'GET', '/admin/users/1/edit')['pattern'], '/admin/**');
eq('match: ** also matches its own prefix', Policy::matchRoute($routes, 'GET', '/admin')['pattern'], '/admin/**');
eq('match: method filter falls through to the next route', Policy::matchRoute($routes, 'GET', '/api/transfers/abc')['pattern'], '/api/**');
eq('match: first route wins', Policy::matchRoute([['pattern' => '/a/*'], ['pattern' => '/a/b']], 'GET', '/a/b')['pattern'], '/a/*');
check('match: no route', Policy::matchRoute($routes, 'GET', '/public') === null);
eq('match: dot-dot cannot dodge a route', Policy::matchRoute($routes, 'GET', '/public/../admin/x')['pattern'], '/admin/**');
eq('match: encoded slash and backslash folded', Policy::normalizePath('/api%2Fx\\y//z/./w?q=1'), '/api/x/y/z/w');
eq('match: case-insensitive', Policy::matchRoute($routes, 'GET', '/ADMIN/x')['pattern'], '/admin/**');
eq('allow when nothing matches', $ev(['path' => '/public'])['action'], 'allow');
$d = $ev(['method' => 'POST', 'path' => '/api/transfers/1', 'ip' => '198.51.100.20']);
eq('ip_deny blocks with 403', [$d['action'], $d['status'], $d['rule']], ['block', 403, 'ip_deny']);
eq('country_deny', $ev(['method' => 'POST', 'path' => '/api/transfers/1', 'country' => 'KP'])['rule'], 'country_deny');
eq('asn_deny', $ev(['method' => 'POST', 'path' => '/api/transfers/1', 'asn' => 64500])['rule'], 'asn_deny');
eq('block_tor', $ev(['method' => 'POST', 'path' => '/api/transfers/1', 'ip' => '185.220.101.4'])['rule'], 'block_tor');
eq('block_datacenter from the compact string', $ev(['path' => '/api/other', 'ip' => '34.100.1.1'])['rule'], 'block_datacenter');
eq('assess_event surfaces for the guard', $ev(['method' => 'POST', 'path' => '/api/transfers/1'])['assess_event'], 'transfer');
$d = $ev(['method' => 'POST', 'path' => '/api/transfers/1', 'body_bytes' => 5000]);
eq('max_body_kb', $d['rule'], 'max_body_kb');
eq('ip_allow refuses others', $ev(['path' => '/admin/x', 'ip' => '1.2.3.4', 'now' => 1_800_000_000])['rule'], 'ip_allow');
eq('ip_allow accepts a listed ip inside hours', $ev(['path' => '/admin/x', 'ip' => '203.0.113.7', 'now' => gmmktime(10, 0, 0, 6, 1, 2026)])['action'], 'allow');
eq('hours blocks outside the window (Lagos is UTC+1)', $ev(['path' => '/admin/x', 'ip' => '203.0.113.7', 'now' => gmmktime(20, 0, 0, 6, 1, 2026)])['rule'], 'hours');
eq('hours: 07:30 UTC is 08:30 Lagos and passes', $ev(['path' => '/admin/x', 'ip' => '203.0.113.7', 'now' => gmmktime(7, 30, 0, 6, 1, 2026)])['action'], 'allow');
eq('bots=block on a bot verdict', $ev(['path' => '/login', 'country' => 'NG', 'bot' => ['verdict' => 'bot']])['rule'], 'bots');
eq('ai_agents=challenge on an ai_agent verdict', $ev(['path' => '/login', 'country' => 'NG', 'bot' => static fn () => ['verdict' => 'ai_agent']])['action'], 'challenge');
eq('humans pass the bot rule', $ev(['path' => '/login', 'country' => 'NG', 'bot' => ['verdict' => 'human'], 'challenge_passed' => true, 'waf' => ['score' => 0]])['action'], 'allow');
eq('country_allow refuses an unknown country', $ev(['path' => '/login', 'bot' => ['verdict' => 'human']])['rule'], 'country_allow');
eq('country_allow refuses another country', $ev(['path' => '/login', 'country' => 'US'])['rule'], 'country_allow');
eq('require_challenge without a pass', $ev(['path' => '/login', 'country' => 'NG', 'bot' => ['verdict' => 'human'], 'waf' => ['score' => 0]])['action'], 'challenge');
eq('waf=block in the route', $ev(['path' => '/login', 'country' => 'NG', 'bot' => ['verdict' => 'human'], 'waf' => ['score' => 9], 'challenge_passed' => true])['rule'], 'waf');
$counts = [];
$rate = static function (string $k, int $limit, int $w) use (&$counts): array {
    $counts[$k] = ($counts[$k] ?? 0) + 1;
    return ['count' => $counts[$k], 'retry_after' => 17];
};
$res = [];
for ($i = 0; $i < 4; $i++) {
    $res[] = $ev(['path' => '/login', 'country' => 'NG', 'bot' => ['verdict' => 'human'], 'rate' => $rate, 'waf' => ['score' => 0], 'challenge_passed' => true]);
}
eq('rate: 3 per window pass, the 4th is 429', array_column($res, 'status'), [200, 200, 200, 429]);
eq('rate: Retry-After from the counter', $res[3]['retry_after'], 17);
$called = false;
$ev(['method' => 'POST', 'path' => '/api/transfers/1', 'ip' => '198.51.100.20', 'bot' => static function () use (&$called) { $called = true; return []; }]);
check('lazy hooks are not called when an earlier rule already blocked', $called === false);
eq('ban: country', $ev(['country' => 'RU'])['rule'], 'ban');
eq('ban: device challenge', $ev(['device' => 'dev-bad'])['action'], 'challenge');
eq('ban: user agent glob', $ev(['user_agent' => 'Evil-Scraper/2.1'])['action'], 'block');
check('ban: step_up asks for a challenge', ($d = $ev(['account' => 'acct-9']))['action'] === 'challenge' && $d['reason'] === 'ban_step_up');
eq('ban: expired ban is ignored', $ev(['ip' => '9.9.9.9'])['action'], 'allow');
eq('ban: scoped ban only applies on its route', [$ev(['path' => '/login', 'asn' => 64511, 'country' => 'NG', 'bot' => ['verdict' => 'human']])['rule'], $ev(['path' => '/other', 'asn' => 64511])['action']], ['ban', 'allow']);
eq('indicator ip block while valid', $ev(['ip' => '45.9.9.9'])['rule'], 'ban');
eq('indicator expires', $ev(['ip' => '45.9.9.9', 'now' => 6000])['action'], 'allow');
eq('indicator cidr', $ev(['ip' => '45.10.200.1'])['action'], 'block');
eq('allowlist wins over bans', $ev(['ip' => '203.0.113.99', 'country' => 'RU'])['action'], 'allow');
eq('needs() lists the lookups a route uses', Policy::needs($bundle, 'GET', '/login'), ['bot', 'rate', 'waf', 'challenge']);
eq('needs() is empty for a plain route', Policy::needs($bundle, 'GET', '/admin/x'), []);

// ---- API client with a scripted transport (no sockets) ---------------------------------------------------------
section('lof v2 client routes');
$tlog = [];
$tscript = [];
$fake = static function (array $o = []) use (&$tlog, &$tscript): LJ2 {
    return new LJ2(apiKey: 'ljk_' . 'test1234_' . str_repeat('x', 32), baseUrl: 'https://lof.test', retries: $o['retries'] ?? 0, backoffMs: 1, timeout: 30.0,
        transport: static function (string $m, string $url, array $h, ?string $body, float $timeout) use (&$tlog, &$tscript): array {
            $p = parse_url($url);
            $key = $m . ' ' . $p['path'];
            $tlog[] = ['method' => $m, 'path' => $p['path'], 'query' => $p['query'] ?? '', 'headers' => array_change_key_case($h, CASE_LOWER), 'body' => $body === null ? null : json_decode($body, true), 'rawbody' => $body, 'timeout' => $timeout];
            $r = $tscript[$key] ?? [200, '{}', []];
            if ($r instanceof Closure) {
                $r = $r($m, $url, $body);
            }
            return [$r[0], is_string($r[1]) ? $r[1] : json_encode($r[1]), $r[2] ?? []];
        });
};
$B = '/api/v1/lof';
$tlog = [];
$lj = $fake();
$lj->lof->cases->list('open', 10, 5);
$lj->lof->cases->get(7);
$lj->lof->cases->assign(7, 'officer@bank.ng');
$lj->lof->cases->note(7, 'called the customer');
$lj->lof->cases->resolve(7, 'confirmed_fraud', 'verified', true, 'mule');
$lj->lof->reports->str([7, 8], 'narrative text');
$lj->lof->reports->ctr('2026-12-01', '2026-12-20');
$lj->lof->reports->list();
$lj->lof->reports->download(12, 'csv');
$lj->lof->webhooks->list();
$lj->lof->webhooks->create('https://hooks.bank.ng/lof', ['case.opened', 'recon.break']);
$lj->lof->webhooks->test(3);
$lj->lof->webhooks->deliveries(3);
$lj->lof->webhooks->delete(3);
$lj->lof->screen('Ada Obi', 'person', '1980-01-02', 'NG', 90);
$lj->lof->screenStatus();
$lj->lof->screenLists->list();
$lj->lof->screenLists->create('staff', [['name' => 'A B']]);
$lj->lof->screenLists->delete(4);
$lj->lof->vault->tokenize('bvn', '22212345678');
$lj->lof->vault->detokenize('lofv_ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'dispute 123');
$lj->lof->vault->delete('lofv_ABCDEFGHIJKLMNOPQRSTUVWXYZ');
$lj->lof->vault->stats();
$lj->lof->vault->rotate();
$lj->lof->audit->append('staff:1', 'limit.change', 'acct:9', ['to' => 5000], '2026-12-20T10:00:00Z');
$lj->lof->audit->list(5, 50);
$lj->lof->audit->verify();
$lj->lof->audit->export(3);
$lj->lof->rules->list();
$lj->lof->rules->create(['name' => 'r', 'when' => ['==' => [['var' => 'event'], 'login']], 'then' => ['decision' => 'review']]);
$lj->lof->rules->update(2, ['enabled' => false]);
$lj->lof->rules->delete(2);
$lj->lof->rules->test(['when' => true], ['event' => 'login']);
$lj->lof->bot->classify(['ip' => '1.2.3.4', 'user_agent' => 'x']);
$lj->lof->bot->verify('lofc_' . str_repeat('a', 30), '1.2.3.4', 'ua');
$lj->lof->net->events([['ip' => '1.2.3.4', 'path' => '/x', 'status' => 404, 'ua' => 'u', 'at' => 1]]);
$lj->lof->net->bundleKey();
$lj->lof->ai->inspect('input', 'hello');
$lj->lof->ai->toolGuard('transfer', ['amount_kobo' => 5], 'u1');
$lj->lof->consortiumReports();
$sig2 = array_map(static fn ($q) => $q['method'] . ' ' . substr($q['path'], strlen($B)) . ($q['query'] !== '' ? '?' . $q['query'] : ''), $tlog);
eq('v2 routes', $sig2, [
    'GET /cases?status=open&limit=10&offset=5', 'GET /cases/7', 'POST /cases/7/assign', 'POST /cases/7/notes', 'POST /cases/7/resolve',
    'POST /reports/str', 'POST /reports/ctr', 'GET /reports', 'GET /reports/12/download?format=csv',
    'GET /webhooks', 'POST /webhooks', 'POST /webhooks/3/test', 'GET /webhooks/3/deliveries', 'DELETE /webhooks/3',
    'POST /screen', 'GET /screen/status', 'GET /screen/lists', 'POST /screen/lists', 'DELETE /screen/lists/4',
    'POST /vault/tokenize', 'POST /vault/detokenize', 'DELETE /vault/lofv_ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'GET /vault/stats', 'POST /vault/rotate',
    'POST /audit/events', 'GET /audit/events?from_seq=5&limit=50', 'GET /audit/verify', 'GET /audit/export?from_seq=3',
    'GET /rules', 'POST /rules', 'PUT /rules/2', 'DELETE /rules/2', 'POST /rules/test',
    'POST /bot/classify', 'POST /bot/verify', 'POST /net/events', 'POST /net/bundle-key', 'POST /ai/inspect', 'POST /ai/tool-guard',
    'GET /consortium/reports',
]);
eq('case assign body', $tlog[2]['body'], ['assignee_email' => 'officer@bank.ng']);
eq('case resolve body', $tlog[4]['body'], ['resolution' => 'confirmed_fraud', 'note' => 'verified', 'report_to_consortium' => true, 'category' => 'mule']);
eq('str body', $tlog[5]['body'], ['case_ids' => [7, 8], 'narrative' => 'narrative text']);
eq('screen body', $tlog[14]['body'], ['name' => 'Ada Obi', 'kind' => 'person', 'dob' => '1980-01-02', 'country' => 'NG', 'threshold' => 90]);
eq('webhook create body', $tlog[10]['body'], ['url' => 'https://hooks.bank.ng/lof', 'events' => ['case.opened', 'recon.break']]);
eq('audit append sends the data object', $tlog[24]['body']['data'], ['to' => 5000]);
check('every write carries an Idempotency-Key', !in_array(null, array_map(static fn ($i) => $tlog[$i]['headers']['idempotency-key'] ?? null, [2, 3, 4, 5, 6, 10, 11, 13, 14, 17, 19, 20, 21, 23, 24, 29, 30, 31]), true));
check('reads carry no Idempotency-Key', !isset($tlog[0]['headers']['idempotency-key']) && !isset($tlog[27]['headers']['idempotency-key']));
check('bundle key and rotate send no body', $tlog[23]['rawbody'] === null && $tlog[36]['rawbody'] === null);
$tlog = [];
$lj->lof->audit->append('a', 'b', 'c');
eq('empty audit data is sent as {}', str_contains((string) $tlog[0]['rawbody'], '"data":{}'), true);
check('invalid resolution refused', $lofThrows(static fn () => $lj->lof->cases->resolve(1, 'maybe')));
check('invalid case status refused', $lofThrows(static fn () => $lj->lof->cases->list('weird')));
check('empty note refused', $lofThrows(static fn () => $lj->lof->cases->note(1, '  ')));
check('path traversal id refused', $lofThrows(static fn () => $lj->lof->cases->get('../admin')));
check('dot-dot id refused', $lofThrows(static fn () => $lj->lof->webhooks->delete('..')));
check('http webhook refused', $lofThrows(static fn () => $lj->lof->webhooks->create('http://x.ng/h', ['case.opened'])));
check('unknown webhook event refused', $lofThrows(static fn () => $lj->lof->webhooks->create('https://x.ng/h', ['nope'])));
check('report format refused', $lofThrows(static fn () => $lj->lof->reports->download(1, 'exe')));
check('empty case_ids refused', $lofThrows(static fn () => $lj->lof->reports->str([], 'x')));
check('vault kind refused', $lofThrows(static fn () => $lj->lof->vault->tokenize('passport', 'x')));
check('vault refuses a card number before sending', $lofThrows(static fn () => $lj->lof->vault->tokenize('free_text', '4111 1111 1111 1111')));
check('vault accepts a non-Luhn 16 digit string', !VaultApi::looksLikeCardNumber('4111 1111 1111 1112'));
check('vault detokenize needs a reason and a lofv_ token', $lofThrows(static fn () => $lj->lof->vault->detokenize('lofv_ABCDEFGHIJKLMNOPQRSTUVWXYZ', ' ')) && $lofThrows(static fn () => $lj->lof->vault->detokenize('x', 'why')));
check('screen refuses a bad kind and threshold', $lofThrows(static fn () => $lj->lof->screen('x', 'robot')) && $lofThrows(static fn () => $lj->lof->screen('x', 'person', null, null, 101)));
check('tool guard refuses float kobo', $lofThrows(static fn () => $lj->lof->ai->toolGuard('transfer', ['amount_kobo' => 1.5], 'u')));
check('bot verify refuses a non-pass token', $lofThrows(static fn () => $lj->lof->bot->verify('abc')));
check('net events batch limits', $lofThrows(static fn () => $lj->lof->net->events([])));
eq('only the tlog calls so far were sent (refusals send nothing)', count($tlog), 1);
$tlog = [];
$tscript["POST $B/cases/9/assign"] = [503, ['error' => ['code' => 'busy', 'message' => 'x']]];
$tscript["POST $B/cases/9/notes"] = [404, ['error' => ['code' => 'not_found', 'message' => 'no']]];
$lj3 = $fake(['retries' => 2]);
check('v2 writes retry 5xx with the same key', ($thrown(static fn () => $lj3->lof->cases->assign(9, 'a@b.ng')) === ApiError::class) && count($tlog) === 3 && count(array_unique(array_column(array_column($tlog, 'headers'), 'idempotency-key'))) === 1);
$tlog = [];
check('v2 writes do not retry 404', $thrown(static fn () => $lj3->lof->cases->note(9, 'x')) === ApiError::class && count($tlog) === 1);

// ---- webhook verification ---------------------------------------------------------------------------------------
section('lof webhook verify');
$whBody = '{"id":"evt_1","type":"case.opened","created_at":"2026-12-20T10:00:00Z","data":{}}';
$whT = 1_800_000_000;
$whHeader = 't=' . $whT . ',v1=' . hash_hmac('sha256', $whT . '.' . $whBody, 'whsec_test_secret');
check('webhook verifies (header string)', WebhooksApi::verify('whsec_test_secret', $whBody, $whHeader, $whT + 10));
check('webhook verifies (headers array, any case)', $lj->lof->webhooks->verify('whsec_test_secret', $whBody, ['content-type' => 'x', 'Lof-Signature' => $whHeader], $whT + 10));
check('webhook body tamper refused', !WebhooksApi::verify('whsec_test_secret', $whBody . ' ', $whHeader, $whT + 10));
check('webhook wrong secret refused', !WebhooksApi::verify('whsec_other', $whBody, $whHeader, $whT + 10));
check('webhook replay window', !WebhooksApi::verify('whsec_test_secret', $whBody, $whHeader, $whT + 400));
check('webhook missing header refused', !WebhooksApi::verify('whsec_test_secret', $whBody, [], $whT));

// ---- audit chain (section D) -----------------------------------------------------------------------------------
section('lof audit chain');
$z = str_repeat('0', 64);
$ev1 = ['seq' => 1, 'at' => '2026-12-20T10:00:00Z', 'actor' => 'staff:1', 'action' => 'login', 'target' => 'acct:1', 'data' => []];
$ev1['prev_hash'] = $z;
$ev1['hash'] = hash('sha256', $z . "\n" . '{"action":"login","actor":"staff:1","at":"2026-12-20T10:00:00Z","data":{},"seq":1,"target":"acct:1"}');
$ev2 = ['seq' => 2, 'at' => '2026-12-20T10:05:00Z', 'actor' => 'staff:2', 'action' => 'limit.change', 'target' => 'acct:1', 'data' => ['from' => 1000, 'to' => 5000, 'note' => 'é/ok']];
$ev2['prev_hash'] = $ev1['hash'];
$ev2['hash'] = hash('sha256', $ev1['hash'] . "\n" . '{"action":"limit.change","actor":"staff:2","at":"2026-12-20T10:05:00Z","data":{"from":1000,"note":"é/ok","to":5000},"seq":2,"target":"acct:1"}');
$ev3 = ['seq' => 3, 'at' => '2026-12-20T10:06:00Z', 'actor' => 'staff:2', 'action' => 'pnd.remove', 'target' => 'acct:2', 'data' => ['ok' => true, 'tags' => ['a', 'b']]];
$ev3['prev_hash'] = $ev2['hash'];
$ev3['hash'] = hash('sha256', $ev2['hash'] . "\n" . '{"action":"pnd.remove","actor":"staff:2","at":"2026-12-20T10:06:00Z","data":{"ok":true,"tags":["a","b"]},"seq":3,"target":"acct:2"}');
$chain = [$ev1, $ev2, $ev3];
eq('chain of 3 verifies', AuditApi::verifyChain($chain), ['ok' => true, 'head_seq' => 3, 'head_hash' => $ev3['hash'], 'first_bad_seq' => null]);
eq('hashEvent matches the hand-built hash', AuditApi::hashEvent($ev1['hash'], $ev2), $ev2['hash']);
$bad = $chain;
$bad[1]['data']['to'] = 9_999_999;
eq('data tamper is located', AuditApi::verifyChain($bad)['first_bad_seq'], 2);
$bad = $chain;
$bad[0]['actor'] = 'attacker';
eq('first event tamper is located', AuditApi::verifyChain($bad)['first_bad_seq'], 1);
eq('removed middle event breaks the link', AuditApi::verifyChain([$ev1, $ev3])['first_bad_seq'], 3);
eq('swapped order is caught', AuditApi::verifyChain([$ev2, $ev1, $ev3])['ok'], false);
eq('first event with a non-genesis prev_hash is refused', AuditApi::verifyChain([array_merge($ev1, ['prev_hash' => str_repeat('1', 64)])])['ok'], false);
eq('a chain slice starting later verifies from its own prev_hash', AuditApi::verifyChain([$ev2, $ev3])['ok'], true);
eq('expected head (anchor) matches', AuditApi::verifyChain($chain, $ev3['hash'])['ok'], true);
eq('expected head mismatch fails', AuditApi::verifyChain($chain, $ev2['hash'])['ok'], false);
eq('empty chain is ok with no head', AuditApi::verifyChain([]), ['ok' => true, 'head_seq' => null, 'head_hash' => null, 'first_bad_seq' => null]);
$lines = implode("\n", array_map(static fn ($e) => json_encode($e, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), [$ev1, $ev2, $ev3]));
$lines = str_replace('"data":[]', '"data":{}', $lines);
eq('JSON lines export verifies (empty {} stays exact)', AuditApi::verifyChain($lines)['ok'], true);
eq('JSON array text verifies', AuditApi::verifyChain('[' . str_replace("\n", ',', $lines) . ']')['ok'], true);
check('floats in audit data refused on append', $lofThrows(static fn () => $lj->lof->audit->append('a', 'b', 'c', ['x' => 1.5])));

// ---- bundle client ----------------------------------------------------------------------------------------------
section('lof bundle client');
$tlog = [];
$tscript = [];
$bundleJson = static fn (int $v, string $key = null): string => json_encode(Bundle::sign(['version' => $v, 'issued_at' => 'now', 'routes' => [['pattern' => '/x', 'rules' => ['waf' => 'block']]]], $key ?? $bkey));
$tscript["GET $B/net/policy-bundle"] = static function (string $m, string $url, ?string $body) use (&$tlog, $bundleJson): array {
    $inm = $tlog[count($tlog) - 1]['headers']['if-none-match'] ?? null;
    return $inm === '"v1"' ? [304, '', ['etag' => '"v1"']] : [200, $bundleJson(1), ['ETag' => '"v1"']];
};
$clk = 1000;
$bc = new BundleClient($fake()->lof, $bkey, ['ttl' => 60, 'clock' => static function () use (&$clk) { return $clk; }]);
eq('bundle fetched and verified', $bc->get()['version'], 1);
eq('a second get inside the ttl makes no request', [$bc->get()['version'], count($tlog)], [1, 1]);
$clk = 1100;
$bc->get();
eq('after the ttl it revalidates with If-None-Match', [$tlog[1]['headers']['if-none-match'], count($tlog)], ['"v1"', 2]);
eq('304 keeps the cached bundle', $bc->get()['version'], 1);
$tscript["GET $B/net/policy-bundle"] = [200, $bundleJson(2, 'lofbk_' . str_repeat('Z', 43)), ['etag' => '"v2"']];
$clk = 1200;
eq('a bundle with a bad signature is rejected and the good one keeps serving', $bc->get()['version'], 1);
check('the rejection is reported', $bc->lastError() !== null && str_contains($bc->lastError(), 'signature'));
$tscript["GET $B/net/policy-bundle"] = [200, $bundleJson(0), []];
$clk = 1300;
eq('an older signed bundle (replay) is refused', $bc->get()['version'], 1);
$tscript["GET $B/net/policy-bundle"] = [200, $bundleJson(5), []];
$clk = 1400;
eq('a newer bundle replaces it', $bc->get()['version'], 5);
$tscript["GET $B/net/policy-bundle"] = [500, ['error' => ['code' => 'boom', 'message' => 'x']]];
$clk = 1500;
eq('a fetch error keeps serving the last good bundle', $bc->get()['version'], 5);
$bc2 = new BundleClient($fake()->lof, $bkey, ['clock' => static fn () => 1]);
check('no bundle and a fetch error gives null', $bc2->get() === null);
check('bundle client refuses a malformed key', $lofThrows(static fn () => new BundleClient($fake()->lof, 'nope')));
check('bundle fetch uses a short timeout and no retries', $tlog[count($tlog) - 1]['timeout'] === 5.0);

// ---- guard ------------------------------------------------------------------------------------------------------
section('lof guard');
$tlog = [];
$tscript = [];
$logs = [];
$gbundle = Bundle::sign(['version' => 1, 'routes' => [
    ['pattern' => '/blocked/**', 'rules' => ['ip_deny' => ['198.51.100.0/24']]],
    ['pattern' => '/pay/**', 'rules' => ['bots' => 'block', 'assess_event' => 'transfer', 'waf' => 'block']],
    ['pattern' => '/secure', 'rules' => ['require_challenge' => true]],
    ['pattern' => '/limited', 'rules' => ['rate' => ['per_ip' => 2, 'window_s' => 60]]],
]], $bkey);
$mkGuard = static function (array $o = []) use (&$logs, $fake, $gbundle): Guard {
    return new Guard($fake()->lof, $o + ['bundle' => $gbundle, 'report_events' => false, 'logger' => static function (string $l, string $m) use (&$logs): void { $logs[] = $l . ': ' . $m; }]);
};
$rq = static fn (array $o = []) => $o + ['method' => 'GET', 'path' => '/ok', 'ip' => '102.89.33.7', 'headers' => ['User-Agent' => 'Mozilla/5.0'], 'query' => [], 'body' => ''];
$g = $mkGuard();
$r = $g->handle($rq());
check('guard allows a clean request', $r['allow'] && $r['decision'] === 'allow' && $r['status'] === 200);
check('guard adds LOF-Request-Id and security headers', preg_match('/\Alofreq_[0-9a-f]{20}\z/', $r['headers']['LOF-Request-Id']) === 1 && isset($r['headers']['Content-Security-Policy'], $r['headers']['Strict-Transport-Security']));
check('guard exposes the csp nonce', $r['csp_nonce'] !== '' && str_contains($r['headers']['Content-Security-Policy'], $r['csp_nonce']));
check('request ids are unique', $g->handle($rq())['request_id'] !== $r['request_id']);
$r = $g->handle($rq(['path' => '/blocked/x', 'ip' => '198.51.100.9']));
check('bundle ip_deny blocks with 403 and a request id', !$r['allow'] && $r['status'] === 403 && $r['rule'] === 'ip_deny' && str_contains($r['body'], $r['request_id']));
check('blocked answers are JSON and not cached', $r['headers']['Content-Type'] === 'application/json' && str_contains($r['headers']['Cache-Control'], 'no-store'));
$r = $g->handle($rq(['path' => '/secure']));
check('challenge route without a pass: 401 + LOF-Challenge', $r['decision'] === 'challenge' && $r['status'] === 401 && $r['headers']['LOF-Challenge'] === 'required');
$tscript["POST $B/bot/verify"] = [200, ['valid' => true, 'bot_score' => 5, 'verdict' => 'human']];
$r = $g->handle($rq(['path' => '/secure', 'headers' => ['User-Agent' => 'UA', 'LOF-Pass' => 'lofc_' . str_repeat('a', 40)]]));
check('challenge route with a valid pass is allowed', $r['allow']);
eq('pass verification sent the token, ip and user agent', end($tlog)['body'], ['token' => 'lofc_' . str_repeat('a', 40), 'ip' => '102.89.33.7', 'user_agent' => 'UA']);
$tscript["POST $B/bot/verify"] = [200, ['valid' => true, 'verdict' => 'human']];
$r = $g->handle($rq(['path' => '/secure', 'headers' => ['User-Agent' => 'UA', 'LOF-Challenge-Token' => 'lofc_' . str_repeat('d', 40), 'LOF-Pass' => 'lofc_' . str_repeat('e', 40)]]));
check('LOF-Challenge-Token is used, and wins over the LOF-Pass alias', $r['allow'] && end($tlog)['body']['token'] === 'lofc_' . str_repeat('d', 40));
$tscript["POST $B/bot/verify"] = [200, ['valid' => false, 'verdict' => 'bot']];
check('an invalid pass is a challenge again', $g->handle($rq(['path' => '/secure', 'headers' => ['LOF-Pass' => 'lofc_' . str_repeat('b', 40)]]))['decision'] === 'challenge');
$tscript["POST $B/bot/verify"] = [200, ['valid' => true, 'verdict' => 'human']];
check('the pass can come from a cookie', $g->handle($rq(['path' => '/secure', 'headers' => ['Cookie' => 'a=1; lof_pass=lofc_' . str_repeat('c', 40)]]))['allow']);
check('a malformed pass never reaches the network', (function () use ($g, $rq, &$tlog) { $n = count($tlog); $g->handle($rq(['path' => '/secure', 'headers' => ['LOF-Pass' => 'junk']])); return count($tlog) === $n; })());
$tscript["POST $B/bot/classify"] = [200, ['verdict' => 'bot', 'bot_score' => 95]];
$tlog = [];
$r = $g->handle($rq(['method' => 'POST', 'path' => '/pay/1', 'headers' => ['User-Agent' => 'python-requests', 'Cookie' => 'sid=secret', 'Authorization' => 'Bearer t', 'X-Api-Key' => 'k', 'Accept' => '*/*']]));
check('bots=block on a bot verdict blocks', !$r['allow'] && $r['rule'] === 'bots');
$sent = $tlog[0]['body'];
check('classify sends ip, user agent and path but never cookies or credentials', $sent['ip'] === '102.89.33.7' && $sent['path'] === '/pay/1' && !isset($sent['headers']['cookie'], $sent['headers']['authorization'], $sent['headers']['x-api-key']) && $sent['headers']['accept'] === '*/*');
$tscript["POST $B/bot/classify"] = [200, ['verdict' => 'bot']];
$gt = $mkGuard(['tarpit' => true, 'tarpit_ms' => 1500]);
$r = $gt->handle($rq(['path' => '/pay/1']));
check('tarpit: bot gets a delayed 403', $r['decision'] === 'tarpit' && $r['status'] === 403 && $r['delay_ms'] === 1500);
$tscript["POST $B/bot/classify"] = [200, ['verdict' => 'human']];
$tscript["POST $B/assess"] = [200, ['decision' => 'allow', 'assessment_id' => 'asm_1']];
$tlog = [];
$r = $g->handle($rq(['method' => 'POST', 'path' => '/pay/1', 'account' => 'user-77']));
$assessCall = array_values(array_filter($tlog, static fn ($q) => str_ends_with($q['path'], '/assess')))[0] ?? null;
check('assess runs on the money route with the event, ip and user_ref', $r['allow'] && $assessCall !== null && $assessCall['body']['event'] === 'transfer' && $assessCall['body']['ip'] === '102.89.33.7' && $assessCall['body']['user_ref'] === 'user-77');
eq('assess event_id is the request id (idempotent)', $assessCall['body']['event_id'] === $r['request_id'] && $assessCall['headers']['idempotency-key'] === $r['request_id'], true);
check('assess call uses the short timeout', $assessCall['timeout'] === 0.8);
$tscript["POST $B/assess"] = [200, ['decision' => 'deny']];
$r = $g->handle($rq(['method' => 'POST', 'path' => '/pay/1']));
check('assess deny blocks 403', !$r['allow'] && $r['status'] === 403 && $r['rule'] === 'assess');
$tscript["POST $B/assess"] = [200, ['decision' => 'step_up']];
$r = $g->handle($rq(['method' => 'POST', 'path' => '/pay/1']));
check('assess step_up challenges', $r['decision'] === 'challenge' && $r['headers']['LOF-Challenge'] === 'required');
$tscript["POST $B/assess"] = [200, ['decision' => 'review']];
$r = $g->handle($rq(['method' => 'POST', 'path' => '/pay/1']));
check('assess review passes with a LOF-Decision header', $r['allow'] && $r['headers']['LOF-Decision'] === 'review');
check('review_action=block holds it', !$mkGuard(['review_action' => 'block'])->handle($rq(['method' => 'POST', 'path' => '/pay/1']))['allow']);
$gb = $mkGuard(['assess_builder' => static fn (array $req, string $ev): array => ['amount_kobo' => 250000, 'identifiers' => [['kind' => 'bvn', 'token' => 'lofh1_x']]]]);
$tscript["POST $B/assess"] = [200, ['decision' => 'allow']];
$tlog = [];
$gb->handle($rq(['method' => 'POST', 'path' => '/pay/1']));
$ac = array_values(array_filter($tlog, static fn ($q) => str_ends_with($q['path'], '/assess')))[0];
eq('assess_builder fields are sent', [$ac['body']['amount_kobo'], $ac['body']['identifiers'][0]['kind']], [250000, 'bvn']);
$tlog = [];
$gf = $mkGuard(['assess_builder' => static fn () => ['amount_kobo' => 12.5]]);
$r = $gf->handle($rq(['method' => 'POST', 'path' => '/pay/1']));
check('a float amount from the builder is refused and the guard fails open', $r['allow'] && !array_filter($tlog, static fn ($q) => str_ends_with($q['path'], '/assess')));
// assess_routes without a bundle
$tscript["POST $B/assess"] = [200, ['decision' => 'deny']];
$gr = new Guard($fake()->lof, ['assess_routes' => ['/api/transfers' => 'transfer'], 'report_events' => false]);
check('assess_routes work without a bundle', !$gr->handle($rq(['method' => 'POST', 'path' => '/api/transfers']))['allow']);
check('assess_routes leave other paths alone', $gr->handle($rq(['path' => '/api/other']))['allow']);
// WAF
$gw = new Guard($fake()->lof, ['waf' => 'block', 'report_events' => false]);
$r = $gw->handle($rq(['query' => ['q' => "1' UNION SELECT password FROM users --"]]));
check('waf block mode blocks an injection', !$r['allow'] && $r['rule'] === 'waf' && $r['status'] === 403);
$gwr = new Guard($fake()->lof, ['report_events' => false]);
$r = $gwr->handle($rq(['query' => ['q' => '<script>alert(1)</script>']]));
check('waf report mode lets it through but flags it', $r['allow'] && in_array('waf_report', $r['flags'], true));
check('waf looks inside a JSON body', !$gw->handle($rq(['method' => 'POST', 'headers' => ['Content-Type' => 'application/json'], 'body' => '{"note":{"a":"<script>alert(1)</script>"}}']))['allow']);
check('waf off', (new Guard($fake()->lof, ['waf' => 'off', 'report_events' => false]))->handle($rq(['query' => ['q' => '<script>']]))['allow']);
// body limit
$gl = new Guard($fake()->lof, ['max_body_bytes' => 100, 'report_events' => false]);
$r = $gl->handle($rq(['method' => 'POST', 'body' => str_repeat('a', 101)]));
check('body over the limit: 413', !$r['allow'] && $r['status'] === 413 && $r['rule'] === 'body_limit');
$r = $gl->handle($rq(['method' => 'POST', 'headers' => ['Content-Length' => '5000'], 'body' => 'x']));
check('declared content-length over the limit: 413 before reading', $r['status'] === 413);
// CSRF
$csrfOpts = ['csrf' => ['secret' => $secret32, 'session' => static fn (array $r) => 'sess-1', 'except' => ['/webhooks/**']]];
$gc = new Guard($fake()->lof, $csrfOpts + ['report_events' => false]);
$tokn = Csrf::issue('sess-1', $secret32);
check('csrf: POST without a token blocked', $gc->handle($rq(['method' => 'POST']))['rule'] === 'csrf');
check('csrf: GET needs no token', $gc->handle($rq())['allow']);
check('csrf: valid double submit passes', $gc->handle($rq(['method' => 'POST', 'headers' => ['X-CSRF-Token' => $tokn, 'Cookie' => 'lof_csrf=' . $tokn]]))['allow']);
check('csrf: header without cookie blocked', !$gc->handle($rq(['method' => 'POST', 'headers' => ['X-CSRF-Token' => $tokn]]))['allow']);
check('csrf: token of another session blocked', !$gc->handle($rq(['method' => 'POST', 'headers' => ['X-CSRF-Token' => Csrf::issue('sess-2', $secret32), 'Cookie' => 'lof_csrf=' . Csrf::issue('sess-2', $secret32)]]))['allow']);
check('csrf: excepted path passes', $gc->handle($rq(['method' => 'POST', 'path' => '/webhooks/lof']))['allow']);
// rate limit
$gq = new Guard($fake()->lof, ['rate' => ['limit' => 2, 'window' => 60, 'store' => new MemoryNonceStore(static fn () => 1000)], 'report_events' => false]);
$codes = [];
for ($i = 0; $i < 3; $i++) {
    $codes[] = $gq->handle($rq())['status'];
}
eq('global rate limit: third request is 429', $codes, [200, 200, 429]);
$r = $gq->handle($rq());
check('429 carries Retry-After', $r['headers']['Retry-After'] === '60' && $r['decision'] === 'rate_limited');
check('another ip has its own bucket', $gq->handle($rq(['ip' => '102.89.33.8']))['allow']);
$codes = [];
$gbr = $mkGuard();
for ($i = 0; $i < 3; $i++) {
    $codes[] = $gbr->handle($rq(['path' => '/limited']))['status'];
}
eq('bundle route rate rule: third request is 429', $codes, [200, 200, 429]);
// fail open / closed
$tscript["POST $B/assess"] = [503, ['error' => ['code' => 'down', 'message' => 'x']]];
$logs = [];
$r = $g->handle($rq(['method' => 'POST', 'path' => '/pay/1']));
check('LOF down: fail open with a logged warning', $r['allow'] && count($logs) > 0 && str_starts_with($logs[0], 'warning'));
$broken = new Guard($fake()->lof, ['bundle' => new BundleClient($fake()->lof, $bkey), 'report_events' => false, 'logger' => static function () {}]);
$tscript["GET $B/net/policy-bundle"] = [500, ['error' => ['code' => 'boom', 'message' => 'x']]];
check('no bundle available: fail open', $broken->handle($rq())['allow']);
$thrower = new Guard($fake()->lof, ['bundle' => $gbundle, 'report_events' => false, 'logger' => static function () {}, 'headers' => ['nonce' => 'x']]);
check('an invalid headers option does not break the request', $thrower->handle($rq())['allow']);
$hard = new Guard($fake()->lof, ['bundle' => $gbundle, 'fail_open' => false, 'report_events' => false, 'logger' => static function () {}, 'now' => static function () { throw new RuntimeException('clock'); }]);
$r = $hard->handle($rq(['path' => '/limited']));
check('fail_open=false answers 503', !$r['allow'] && $r['status'] === 503 && $r['headers']['Retry-After'] === '5');
$soft = new Guard($fake()->lof, ['bundle' => $gbundle, 'report_events' => false, 'logger' => static function () {}, 'now' => static function () { throw new RuntimeException('clock'); }]);
check('default is fail open on an internal error', $soft->handle($rq(['path' => '/limited']))['allow']);
// events
$tlog = [];
$tscript = [];
$ge = new Guard($fake()->lof, ['bundle' => $gbundle, 'report_events' => true, 'logger' => static function () {}]);
$ge->handle($rq(['path' => '/blocked/x', 'ip' => '198.51.100.9', 'headers' => ['User-Agent' => 'scanner/1']]));
$ge->handle($rq(['path' => '/ok']));
check('events are queued, not sent per request', count($tlog) === 0);
$ge->flushEvents();
$batch = $tlog[0]['body']['events'] ?? [];
check('flushEvents sends one batch with ip, path, status, ua, at', count($tlog) === 1 && count($batch) === 2 && $batch[0]['status'] === 403 && $batch[0]['ua'] === 'scanner/1' && $batch[0]['path'] === '/blocked/x' && isset($batch[0]['at']));
$tlog = [];
$ge->flushEvents();
check('flush with nothing queued sends nothing', count($tlog) === 0);
// fromGlobals
$_SERVER = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/pay/1?x=1', 'REMOTE_ADDR' => '102.89.33.7', 'HTTP_USER_AGENT' => 'UA', 'HTTP_X_FORWARDED_FOR' => '1.1.1.1, 2.2.2.2', 'CONTENT_TYPE' => 'application/json'];
$_GET = ['x' => '1'];
$fg = Guard::fromGlobals();
eq('fromGlobals reads method, path, ip and headers', [$fg['method'], $fg['path'], $fg['ip'], $fg['headers']['user-agent'], $fg['headers']['content-type']], ['POST', '/pay/1', '102.89.33.7', 'UA', 'application/json']);
eq('fromGlobals can trust a proxy header', Guard::fromGlobals('X-Forwarded-For')['ip'], '1.1.1.1');

// ---- PSR-15 and Laravel adapters ---------------------------------------------------------------------------------
section('lof psr-15 and laravel');
require_once __DIR__ . '/../src/Lof/Psr15Middleware.php';
final class T_Stream implements Psr\Http\Message\StreamInterface
{
    public function __construct(private string $s)
    {
    }

    public function __toString(): string
    {
        return $this->s;
    }
}
final class T_Uri implements Psr\Http\Message\UriInterface
{
    public function __construct(private string $p)
    {
    }

    public function getPath(): string
    {
        return $this->p;
    }
}
final class T_Req implements Psr\Http\Message\ServerRequestInterface
{
    public array $attrs = [];

    public function __construct(public string $m, public string $path, public array $h = [], public string $body = '')
    {
    }

    public function getHeaders(): array
    {
        return array_map(static fn ($v) => [$v], $this->h);
    }

    public function getHeaderLine(string $name): string
    {
        return $this->h[$name] ?? '';
    }

    public function withHeader(string $name, $value): static
    {
        $c = clone $this;
        $c->h[$name] = $value;
        return $c;
    }

    public function getBody(): Psr\Http\Message\StreamInterface
    {
        return new T_Stream($this->body);
    }

    public function getMethod(): string
    {
        return $this->m;
    }

    public function getUri(): Psr\Http\Message\UriInterface
    {
        return new T_Uri($this->path);
    }

    public function getServerParams(): array
    {
        return ['REMOTE_ADDR' => '102.89.33.7'];
    }

    public function getQueryParams(): array
    {
        return [];
    }

    public function getAttribute(string $name, $default = null)
    {
        return $this->attrs[$name] ?? $default;
    }

    public function withAttribute(string $name, $value): static
    {
        $c = clone $this;
        $c->attrs[$name] = $value;
        return $c;
    }
}
final class T_Resp implements Psr\Http\Message\ResponseInterface
{
    public function __construct(public int $status = 200, public array $h = [], public string $body = '')
    {
    }

    public function getStatusCode(): int
    {
        return $this->status;
    }

    public function getHeaders(): array
    {
        return array_map(static fn ($v) => [$v], $this->h);
    }

    public function getHeaderLine(string $name): string
    {
        return $this->h[$name] ?? '';
    }

    public function withHeader(string $name, $value): static
    {
        $c = clone $this;
        $c->h[$name] = $value;
        return $c;
    }

    public function getBody(): Psr\Http\Message\StreamInterface
    {
        return new T_Stream($this->body);
    }
}
final class T_Handler implements Psr\Http\Server\RequestHandlerInterface
{
    public ?T_Req $seen = null;

    public function handle(Psr\Http\Message\ServerRequestInterface $request): Psr\Http\Message\ResponseInterface
    {
        $this->seen = $request;
        return new T_Resp(200, ['X-App' => 'yes'], 'ok');
    }
}
$mw = new LinearJeph\Lof\Psr15Middleware($mkGuard(), static fn (int $s, array $h, string $b) => new T_Resp($s, $h, $b));
check('psr15 middleware implements MiddlewareInterface', $mw instanceof Psr\Http\Server\MiddlewareInterface);
$h = new T_Handler();
$resp = $mw->process(new T_Req('GET', '/ok', ['User-Agent' => 'UA']), $h);
check('psr15 allow: handler runs and the app response is returned', $resp->status === 200 && $resp->body === 'ok' && $resp->h['X-App'] === 'yes');
check('psr15 allow: security headers and request id added', isset($resp->h['Content-Security-Policy'], $resp->h['LOF-Request-Id']));
check('psr15 allow: request attributes set for the app', str_starts_with((string) $h->seen->attrs['lof.request_id'], 'lofreq_') && $h->seen->attrs['lof.csp_nonce'] !== '');
$h2 = new T_Handler();
$resp = $mw->process(new T_Req('GET', '/secure', ['User-Agent' => 'UA']), $h2);
check('psr15 block: responder answers and the handler never runs', $resp->status === 401 && $h2->seen === null && $resp->h['LOF-Challenge'] === 'required');
$mwq = new LinearJeph\Lof\Psr15Middleware($mkGuard(), static fn (int $s, array $h, string $b) => new T_Resp($s, $h, $b), ['account' => static fn ($r) => 'acct-from-hook']);
check('psr15 account hook is accepted', $mwq->process(new T_Req('GET', '/ok'), new T_Handler())->status === 200);

// Laravel middleware with duck-typed request and response
if (!class_exists('Symfony\Component\HttpFoundation\Response')) {
    eval('namespace Symfony\Component\HttpFoundation; class ParameterBag { public function __construct(public array $a = []) {} public function all(): array { return $this->a; } public function set($k, $v) { $this->a[$k] = $v; } }
          class ResponseHeaderBag { public array $h = []; public function has($k): bool { return isset($this->h[$k]); } public function set($k, $v) { $this->h[$k] = $v; } }
          class Response { public ResponseHeaderBag $headers; public function __construct(public string $content = "", public int $status = 200, array $headers = []) { $this->headers = new ResponseHeaderBag(); $this->headers->h = $headers; } }');
}
final class T_LReq
{
    public $headers;
    public $query;
    public $attributes;

    public function __construct(public string $method, public string $path, array $h = [], public string $body = '')
    {
        $this->headers = new Symfony\Component\HttpFoundation\ParameterBag($h);
        $this->query = new Symfony\Component\HttpFoundation\ParameterBag([]);
        $this->attributes = new Symfony\Component\HttpFoundation\ParameterBag([]);
    }

    public function getMethod()
    {
        return $this->method;
    }

    public function getPathInfo()
    {
        return $this->path;
    }

    public function ip()
    {
        return '102.89.33.7';
    }

    public function getContent()
    {
        return $this->body;
    }

    public function user()
    {
        return new class {
            public function getAuthIdentifier()
            {
                return 55;
            }
        };
    }
}
$lg = new LinearJeph\Lof\Laravel\LofGuard($mkGuard());
$resp = $lg->handle(new T_LReq('GET', 'ok', ['user-agent' => ['UA']]), static fn ($r) => new Symfony\Component\HttpFoundation\Response('fine', 200));
check('laravel allow: next() response gets the headers', $resp->content === 'fine' && $resp->headers->has('LOF-Request-Id') && $resp->headers->has('Content-Security-Policy'));
$lreq = new T_LReq('GET', 'blocked/x', ['user-agent' => ['UA']]);
$resp = (new LinearJeph\Lof\Laravel\LofGuard(new Guard($fake()->lof, ['bundle' => Bundle::sign(['version' => 1, 'routes' => [['pattern' => '/blocked/**', 'rules' => ['ip_deny' => ['102.89.33.0/24']]]]], $bkey), 'report_events' => false])))->handle($lreq, static fn ($r) => new Symfony\Component\HttpFoundation\Response('never', 200));
check('laravel block: 403 Response with request id and no next()', $resp->status === 403 && $resp->content !== 'never' && $resp->headers->has('LOF-Request-Id'));
$resp = $lg->handle($lreq2 = new T_LReq('GET', 'ok', ['user-agent' => ['UA']]), static fn ($r) => new Symfony\Component\HttpFoundation\Response('x'));
check('laravel allow: request attributes carry the request id', str_starts_with((string) $lreq2->attributes->a['lof.request_id'], 'lofreq_'));
// service provider (a stub base class stands in for Laravel)
if (!class_exists('Illuminate\Support\ServiceProvider')) {
    eval('namespace Illuminate\Support; class ServiceProvider { public $app; public array $merged = []; public array $published = []; public function __construct($app) { $this->app = $app; } public function mergeConfigFrom($p, $k) { $this->merged[$k] = require $p; } public function publishes(array $paths, $group = null) { $this->published[$group] = $paths; } }');
}
if (!function_exists('env')) {
    function env(string $k, $d = null)
    {
        return $d;
    }
}
require_once __DIR__ . '/../src/Lof/Laravel/LofServiceProvider.php';
check('service provider class exists when Laravel is present', class_exists('LinearJeph\Lof\Laravel\LofServiceProvider'));
final class T_Cfg
{
    public function __construct(private array $c)
    {
    }

    public function get(string $key, $default = null)
    {
        $v = $this->c;
        foreach (explode('.', $key) as $p) {
            $v = is_array($v) ? ($v[$p] ?? null) : null;
        }
        return $v ?? $default;
    }
}
final class T_App implements ArrayAccess
{
    public array $bindings = [];
    public array $config = ['lof' => ['api_key' => 'ljk_test1234_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx', 'base_url' => 'https://lof.test', 'guard' => ['fail_open' => true, 'waf' => 'block', 'bundle_key' => null]]];
    private array $made = [];

    public function singleton($abstract, $factory): void
    {
        $this->bindings[$abstract] = $factory;
    }

    public function make($abstract)
    {
        return $this->made[$abstract] ??= ($this->bindings[$abstract])($this);
    }

    public function offsetExists(mixed $o): bool
    {
        return $o === 'config';
    }

    public function offsetGet(mixed $o): mixed
    {
        return new T_Cfg($this->config);
    }

    public function offsetSet(mixed $o, mixed $v): void
    {
    }

    public function offsetUnset(mixed $o): void
    {
    }
}
$sp = new LinearJeph\Lof\Laravel\LofServiceProvider(new T_App());
$sp->register();
check('provider merges the default config', isset($sp->merged['lof']['guard']['fail_open']));
check('provider binds Client, Api and Guard', ($c1 = $sp->app->make(LJ2::class)) instanceof LJ2 && $sp->app->make(LinearJeph\Lof\Api::class) === $c1->lof && $sp->app->make(Guard::class) instanceof Guard);

// ---- extras ------------------------------------------------------------------------------------------------------
section('lof extras');
eq('kobo: int', Kobo::check(250000), 250000);
eq('kobo: digit string', Kobo::check('250000'), 250000);
eq('kobo: zero', Kobo::check(0), 0);
foreach ([12.5, 12.0, '12.50', '1e3', ' 5', '+5', '5 ', true, null, [], '', 'abc', '007', '9223372036854775808', -5, '-5', NAN, INF] as $i => $bad) {
    check("kobo refuses #$i " . json_encode(is_float($bad) && !is_finite($bad) ? 'nonfinite' : $bad), !Kobo::valid($bad));
}
eq('kobo: negative allowed on request', Kobo::check(-5, true), -5);
eq('kobo: int64 max', Kobo::check('9223372036854775807'), PHP_INT_MAX);
$rule = new LinearJeph\Lof\Laravel\KoboRule(min: 100, max: 1000);
foreach ([50 => false, 100 => true, 1000 => true, 1001 => false] as $val => $want) {
    $f = null;
    $rule->validate('amount', $val, static function (string $m) use (&$f) { $f = $m; });
    check("kobo rule bounds $val", ($f === null) === $want);
}
$f = null;
$rule->validate('amount', 12.5, static function (string $m) use (&$f) { $f = $m; });
check('kobo rule refuses a float with a named message', $f !== null && str_contains($f, 'amount') && str_contains($f, 'whole number of kobo'));
check('kobo rule legacy passes/message', $rule->passes('a', '500') && !$rule->passes('a', '5.5') && $rule->message() !== '');
$cast = new LinearJeph\Lof\Laravel\KoboCast();
eq('kobo cast get', $cast->get(null, 'amount_kobo', '2500', []), 2500);
eq('kobo cast set', $cast->set(null, 'amount_kobo', 2500, []), 2500);
eq('kobo cast null passes through', $cast->set(null, 'amount_kobo', null, []), null);
check('kobo cast refuses a float on write', $lofThrows(static fn () => $cast->set(null, 'amount_kobo', 12.5, [])));
check('kobo cast refuses a decimal string on write', $lofThrows(static fn () => $cast->set(null, 'amount_kobo', '12.50', [])));

eq('redact: bvn', Redact::text('bvn 22212345678 ok'), 'bvn [ID REDACTED] ok');
eq('redact: local phone', Redact::text('call 08031234567 now'), 'call [PHONE REDACTED] now');
eq('redact: international phone', Redact::text('call +234 803 123 4567 now'), 'call [PHONE REDACTED] now');
eq('redact: email', Redact::text('mail ada@example.ng please'), 'mail a***@example.ng please');
eq('redact: card number (Luhn)', Redact::text('card 4111 1111 1111 1111 end'), 'card [CARD REDACTED] end');
eq('redact: a non-Luhn long number is not called a card', str_contains(Redact::text('ref 4111 1111 1111 1112'), 'CARD'), false);
eq('redact: account number near the word account', Redact::text('account no: 0123456789'), 'account no: [ACCOUNT REDACTED]');
eq('redact: ljk key', Redact::text('key ljk_abcdefgh12345678'), 'key ljk_[REDACTED]');
eq('redact: bearer token', Redact::text('Authorization: Bearer abcdefghijklmnop'), 'Authorization: Bearer [REDACTED]');
eq('redact: jwt', Redact::text('t=' . $tok), 't=[JWT REDACTED]');
eq('redact: plain text untouched', Redact::text('transfer of 5000 kobo done in 12 ms'), 'transfer of 5000 kobo done in 12 ms');
$rec = (new Redact())(['message' => 'user ada@example.ng', 'context' => ['password' => 'hunter2', 'note' => 'bvn 22212345678', 'nested' => ['pin' => '1234', 'ok' => 'fine']], 'extra' => []]);
eq('monolog 2 array record redacted', [$rec['message'], $rec['context']['password'], $rec['context']['note'], $rec['context']['nested']], ['user a***@example.ng', '[REDACTED]', 'bvn [ID REDACTED]', ['pin' => '[REDACTED]', 'ok' => 'fine']]);
$lr = new class {
    public string $message = 'phone 08031234567';
    public array $context = ['api_key' => 'abc'];
    public array $extra = [];

    public function with(...$a): static
    {
        $c = clone $this;
        foreach ($a as $k => $v) {
            $c->$k = $v;
        }
        return $c;
    }
};
$out = (new Redact())($lr);
eq('monolog 3 LogRecord redacted', [$out->message, $out->context['api_key']], ['phone [PHONE REDACTED]', '[REDACTED]']);

$idem = new MemoryIdempotencyStore(static fn () => 1000);
$runs = 0;
$work = static function () use (&$runs): array {
    $runs++;
    return ['status' => 201, 'body' => '{"id":"tx1"}'];
};
$a1 = Idempotency::run($idem, 'key-12345678', 'POST /transfers {"a":1}', $work);
$a2 = Idempotency::run($idem, 'key-12345678', 'POST /transfers {"a":1}', $work);
eq('idempotency: first runs, second replays', [$a1['replayed'], $a2['replayed'], $runs, $a2['body'], $a2['status']], [false, true, 1, '{"id":"tx1"}', 201]);
check('idempotency: replay is marked', $a2['headers']['Idempotent-Replayed'] === 'true');
eq('idempotency: same key, different request: 422', Idempotency::run($idem, 'key-12345678', 'POST /transfers {"a":2}', $work)['status'], 422);
eq('idempotency: bad key: 400', Idempotency::run($idem, 'x', 'p', $work)['status'], 400);
$inflight = new MemoryIdempotencyStore(static fn () => 1000);
$inflight->begin('key-aaaaaaaa', hash('sha256', 'p'), 60);
eq('idempotency: in flight: 409', Idempotency::run($inflight, 'key-aaaaaaaa', 'p', $work)['status'], 409);
$e500 = new MemoryIdempotencyStore(static fn () => 1000);
$n500 = 0;
Idempotency::run($e500, 'key-bbbbbbbb', 'p', static function () use (&$n500): array { $n500++; return ['status' => 500, 'body' => 'x']; });
Idempotency::run($e500, 'key-bbbbbbbb', 'p', static function () use (&$n500): array { $n500++; return ['status' => 200, 'body' => 'y']; });
eq('idempotency: 5xx is not stored, a retry runs again', $n500, 2);
$ex = new MemoryIdempotencyStore(static fn () => 1000);
check('idempotency: a throwing handler aborts the key', $thrown(static fn () => Idempotency::run($ex, 'key-cccccccc', 'p', static function (): array { throw new RuntimeException('x'); })) === RuntimeException::class && $ex->get('key-cccccccc') === null);
$clockI = 1000;
$exp = new MemoryIdempotencyStore(static function () use (&$clockI) { return $clockI; });
Idempotency::run($exp, 'key-dddddddd', 'p', $work, 100);
$clockI = 1200;
$before = $runs;
Idempotency::run($exp, 'key-dddddddd', 'p', $work, 100);
eq('idempotency: keys expire', $runs, $before + 1);
check('apcu store refuses without the extension (or works with it)', function_exists('apcu_add') || $lofThrows(static fn () => new ApcuStore()));
