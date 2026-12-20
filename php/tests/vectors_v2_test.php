<?php
declare(strict_types=1);

// Shared cross-language vectors: docs/lof/vectors-v2.json (canonical JSON, JWT, session, CSRF, request signing, bundle,
// audit chain, glob) and docs/lof/vectors-v2-firewall.json (bundle signatures, glob, request -> decision).
// Included by run.php (uses check/eq/section). Falls back to tests/vectors/ when the monorepo docs are absent (published package).

use LinearJeph\Lof\AuditApi;
use LinearJeph\Lof\B64;
use LinearJeph\Lof\Bundle;
use LinearJeph\Lof\Canonical;
use LinearJeph\Lof\Csrf;
use LinearJeph\Lof\Jwt;
use LinearJeph\Lof\JwtException;
use LinearJeph\Lof\LofException;
use LinearJeph\Lof\Policy;
use LinearJeph\Lof\RequestSigning;
use LinearJeph\Lof\Session;

$vecPath = static function (string $name): ?string {
    foreach ([__DIR__ . '/../../../docs/lof/' . $name, __DIR__ . '/vectors/' . $name] as $p) {
        if (is_file($p)) {
            return $p;
        }
    }
    return null;
};
$vecLoad = static function (string $name) use ($vecPath): ?array {
    $p = $vecPath($name);
    if ($p === null) {
        return null;
    }
    $t = (string) file_get_contents($p);
    return ['assoc' => json_decode($t, true, 512), 'obj' => json_decode($t, false, 512), 'text' => $t];
};

$V = $vecLoad('vectors-v2.json');
$F = $vecLoad('vectors-v2-firewall.json');
$vcount = [];
$vc = static function (string $cat, string $name, bool $ok, string $detail = '') use (&$vcount): void {
    $vcount[$cat] = ($vcount[$cat] ?? 0) + ($ok ? 1 : 0);
    check("vector $cat: $name", $ok, $detail);
};

section('shared vectors v2');
if ($V === null) {
    check('vectors-v2.json is present', false, 'docs/lof/vectors-v2.json not found');
} else {
    $a = $V['assoc'];
    $o = $V['obj'];
    foreach ($o->canonical_json as $i => $c) {
        $vc('canonical', "#$i", Canonical::encode($c->input) === $c->canonical);
    }
    $threw = false;
    try {
        Canonical::encode(json_decode($a['canonical_json_invalid'][0]['input_json'], false));
    } catch (LofException) {
        $threw = true;
    }
    $vc('canonical', 'float refused', $threw);

    $jk = $a['jwt'];
    foreach ($jk['cases'] as $c) {
        $key = match ($c['key']['type']) {
            'hmac' => $c['key']['value'],
            'public_pem' => $c['key']['pem'],
            'hmac_map' => $c['key']['keys'],
        };
        $res = null;
        try {
            $res = ['ok' => true, 'payload' => Jwt::verify($c['token'], $key, $c['options'])];
        } catch (JwtException $e) {
            $res = ['ok' => false, 'code' => $e->reason];
        } catch (Throwable $e) {
            $res = ['ok' => false, 'code' => 'exception:' . $e->getMessage()];
        }
        $want = $c['expect'];
        $ok = $res['ok'] === $want['ok'] && ($want['ok'] ? $res['payload'] == $want['payload'] : $res['code'] === $want['code']);
        $vc('jwt', $c['name'], $ok, json_encode($res));
    }

    $S = $a['session'];
    foreach ($S['cases'] as $i => $c) {
        $got = Session::verifyFull($c['token'], $S['secret'], $c['verify_at']);
        $ok = $c['expect']['ok'] ? ($got !== null && $got['value'] === $c['expect']['value'] && $got['iat'] === $c['expect']['iat'] && $got['exp'] === $c['expect']['exp']) : $got === null;
        if (isset($c['now'])) {
            $ok = $ok && Session::sign($c['value'], $S['secret'], $c['ttl'], $c['now']) === $c['token'];
        }
        $vc('session', "#$i", $ok);
    }

    $C = $a['csrf'];
    foreach ($C['cases'] as $i => $c) {
        $ok = Csrf::verify($c['verify_session_id'], $C['secret'], $c['token']) === $c['valid'];
        $vc('csrf', "#$i", $ok);
    }

    $R = $a['request_signing'];
    foreach ($R['cases'] as $i => $c) {
        $ok = RequestSigning::verify($R['secret'], $c['method'], $c['path'], $c['body'], $c['header'], $c['verify_at']) === $c['valid'];
        if ($c['valid']) {
            $ok = $ok && RequestSigning::sign($c['method'], $c['path'], $c['body'], $R['secret'], $c['t'])['LOF-Signature'] === $c['header'];
        }
        $vc('request_signing', "#$i", $ok);
    }

    $B = $o->bundle;
    $bundleText = json_encode($B->bundle, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    $body = clone $B->bundle;
    unset($body->signature);
    $vc('bundle', 'canonical', Canonical::encode($body) === $B->canonical);
    $verified = true;
    try {
        Bundle::verify($bundleText, $B->key);
    } catch (LofException) {
        $verified = false;
    }
    $vc('bundle', 'signature verifies', $verified);
    $tam = clone $B->bundle;
    $tam->version = 43;
    $tamOk = false;
    try {
        Bundle::verify(json_encode($tam), $B->key);
    } catch (LofException) {
        $tamOk = true;
    }
    $vc('bundle', 'tampered refused', $tamOk === !$B->tampered_valid);

    $A = $a['audit_chain'];
    $r = AuditApi::verifyChain($V['text'] === '' ? [] : json_encode($o->audit_chain->events));
    $vc('audit_chain', 'valid chain', $r['ok'] === true && $r['head_hash'] === $A['head_hash']);
    $vc('audit_chain', 'head anchor', AuditApi::verifyChain(json_encode($o->audit_chain->events), $A['head_hash'])['ok'] === true);
    $r = AuditApi::verifyChain(json_encode($o->audit_chain->tampered_events));
    $vc('audit_chain', 'tamper detected', $r['ok'] === false && $r['first_bad_seq'] === $A['tampered_first_bad_seq']);
    $r = AuditApi::verifyChain(json_encode($o->audit_chain->gap_events));
    $vc('audit_chain', 'gap detected', $r['ok'] === false && $r['first_bad_seq'] === $A['gap_first_bad_seq']);
    foreach ($o->audit_chain->events as $e) {
        $ev = json_decode(json_encode($e), true);
        $vc('audit_chain', 'hash seq ' . $e->seq, AuditApi::hashEvent($ev['prev_hash'], $ev) === $ev['hash']);
    }

    foreach ($a['glob'] as $i => $g) {
        $vc('glob', "#$i {$g['pattern']} {$g['path']}", Policy::globMatch($g['pattern'], $g['path']) === $g['match']);
    }
}

section('shared vectors firewall');
if ($F === null) {
    check('vectors-v2-firewall.json is present', false, 'docs/lof/vectors-v2-firewall.json not found');
} else {
    $fa = $F['assoc'];
    $fo = $F['obj'];
    foreach ($fo->signature_cases as $i => $c) {
        $text = json_encode($c->bundle, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $body = clone $c->bundle;
        unset($body->signature);
        $valid = true;
        try {
            Bundle::verify($text, $c->key);
        } catch (LofException) {
            $valid = false;
        }
        $vc('fw_signature', $c->name, $valid === $c->valid && (!$c->valid || Canonical::encode($body) === $c->canonical));
    }
    foreach ($fo->bundles as $name => $b) {
        $valid = true;
        try {
            Bundle::verify(json_encode($b, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), $fa['bundle_key']);
        } catch (LofException) {
            $valid = false;
        }
        $vc('fw_signature', "bundle $name", $valid);
    }
    foreach ($fa['glob_cases'] as $i => $g) {
        $vc('fw_glob', "#$i {$g['pattern']} {$g['path']}", Policy::globMatch($g['pattern'], $g['path']) === $g['match']);
    }
    foreach ($fa['cases'] as $c) {
        $got = Policy::decide($fa['bundles'][$c['bundle']], $c['request']);
        $vc('fw_cases', $c['name'], $got == $c['expect'], json_encode($got) . ' want ' . json_encode($c['expect']));
    }
}
echo '  vector pass counts: ' . json_encode($vcount) . "\n";
