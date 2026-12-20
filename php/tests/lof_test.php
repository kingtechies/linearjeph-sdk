<?php
declare(strict_types=1);

// LOF tests. Included by products_test.php (uses its check/eq/section helpers and its fake server helpers $mk, $script, $reqs, $reset).

use LinearJeph\Lof\Crypto;
use LinearJeph\Lof\Lof;
use LinearJeph\Lof\LofException;
use LinearJeph\Lof\Money;
use LinearJeph\Lof\Nuban;
use LinearJeph\Products\ApiError;

/** @return bool whether $fn threw $class */
$lofThrows = static function (callable $fn, string $class = LofException::class): bool {
    try {
        $fn();
    } catch (Throwable $e) {
        return $e instanceof $class;
    }
    return false;
};

$vec = json_decode((string) file_get_contents(__DIR__ . '/lof_vectors.json'), true);
eq('lof vectors version', $vec['version'], 'lof-vectors/1');

section('lof tokenize and mask');
foreach ($vec['tokenize'] as $c) {
    eq("normalize {$c['kind']} " . json_encode($c['value']), Lof::normalize($c['kind'], $c['value']), $c['normalized']);
    eq("token {$c['kind']} " . json_encode($c['value']), Lof::tokenize($c['kind'], $c['value']), $c['token']);
}
foreach ($vec['tokenize_invalid'] as $c) {
    check("invalid {$c['kind']} " . json_encode($c['value']), $lofThrows(static fn () => Lof::tokenize($c['kind'], $c['value'])));
}
check('unknown kind throws', $lofThrows(static fn () => Lof::tokenize('passport', 'x')));
check('device over 256 throws', $lofThrows(static fn () => Lof::tokenize('device', str_repeat('a', 257))));
check('two @ throws', $lofThrows(static fn () => Lof::tokenize('email', 'a@b@c.ng')));
check('empty local after +tag throws', $lofThrows(static fn () => Lof::tokenize('email', '+x@example.ng')));
foreach ($vec['mask'] as $c) {
    eq("mask {$c['kind']}", Lof::mask($c['kind'], $c['value']), $c['masked']);
}
check('ip cannot be masked', $lofThrows(static fn () => Lof::mask('ip', '1.2.3.4')));

section('lof money');
foreach ($vec['money_parse'] as $c) {
    eq('parse ' . $c['input'], Money::parse($c['input']), $c['kobo']);
}
foreach ($vec['money_parse_invalid'] as $s) {
    check('parse rejects ' . json_encode($s), $lofThrows(static fn () => Money::parse($s)));
}
foreach ($vec['money_format'] as $c) {
    eq('format ' . $c['kobo'], Money::format($c['kobo']), $c['text']);
}
foreach ($vec['allocate'] as $c) {
    eq('allocate ' . $c['total'] . ' ' . json_encode($c['ratios']), Money::allocate($c['total'], $c['ratios']), $c['parts']);
}
foreach ($vec['fee_bps'] as $c) {
    eq('fee ' . $c['amount_kobo'] . '@' . $c['bps'], Money::feeBps($c['amount_kobo'], $c['bps']), $c['fee_kobo']);
}
check('add overflow', $lofThrows(static fn () => Money::add(PHP_INT_MAX, 1), OverflowException::class));
check('sub underflow', $lofThrows(static fn () => Money::sub(PHP_INT_MIN, 1), OverflowException::class));
eq('add mixed signs', Money::add(5, -7), -2);
check('fee overflow', $lofThrows(static fn () => Money::feeBps(PHP_INT_MAX, 20000), OverflowException::class));
check('fee rejects negative', $lofThrows(static fn () => Money::feeBps(-1, 10)));
check('format rejects float', $lofThrows(static fn () => Money::format(12.5), TypeError::class));
check('add rejects float', $lofThrows(static fn () => Money::add(1.5, 1), TypeError::class));
check('feeBps rejects float', $lofThrows(static fn () => Money::feeBps(100.0, 10), TypeError::class));
eq('format int min', Money::format(PHP_INT_MIN), '-92233720368547758.08');
eq('allocate negative', Money::allocate(-100, [1, 1, 1]), [-34, -33, -33]);
check('allocate bad ratios', $lofThrows(static fn () => Money::allocate(10, [])) && $lofThrows(static fn () => Money::allocate(10, [0, 0])) && $lofThrows(static fn () => Money::allocate(10, [-1, 2])) && $lofThrows(static fn () => Money::allocate(10, [1.5, 2])));
eq('parse max', Money::parse('9999999999999999.99'), 999999999999999999);

section('lof nuban');
foreach ($vec['nuban'] as $c) {
    eq("nuban {$c['bank_code']} {$c['account']}", Nuban::valid($c['bank_code'], $c['account']), $c['valid']);
}
eq('check digit', Nuban::checkDigit('058', '012345678'), 5);
check('check digit rejects 2 digit bank', $lofThrows(static fn () => Nuban::checkDigit('58', '012345678')));

section('lof webhook');
$w = $vec['webhook'];
eq('webhook valid', Crypto::verifyWebhook($w['secret'], $w['body'], $w['header'], $w['now'], $w['tolerance_s']), $w['valid']);
eq('webhook tampered body', Crypto::verifyWebhook($w['secret'], $w['tampered_body'], $w['header'], $w['now'], $w['tolerance_s']), false);
eq('webhook expired', Crypto::verifyWebhook($w['secret'], $w['body'], $w['header'], $w['expired_now'], $w['tolerance_s']), false);
eq('webhook default tolerance', Crypto::verifyWebhook($w['secret'], $w['body'], $w['header'], $w['now']), true);
eq('webhook wrong secret', Crypto::verifyWebhook('other', $w['body'], $w['header'], $w['now']), false);
foreach (['', 't=1', 'v1=abcd', 't=x,v1=00', 'garbage'] as $h) {
    eq('webhook bad header ' . json_encode($h), Crypto::verifyWebhook($w['secret'], $w['body'], $h, $w['now']), false);
}

section('lof pin and seal');
$h = Crypto::hashPin('482913');
check('pin hash is argon2id or bcrypt', str_starts_with($h, '$argon2id$') || str_starts_with($h, '$2y$'), $h);
eq('pin verifies', Crypto::verifyPin('482913', $h), true);
eq('wrong pin fails', Crypto::verifyPin('482914', $h), false);
check('salt differs', Crypto::hashPin('482913') !== $h);
eq('foreign scrypt format is not accepted', Crypto::verifyPin('482913', 'scrypt$32768$8$1$AAECAwQFBgcICQoLDA0ODw==$nVLvyZ/xcAN+KOEMCAg5u24AE/jSn9gzcXDiYRs0mi8='), false);
eq('garbage stored is false', Crypto::verifyPin('1', ''), false);
$key = str_repeat("\x07", 32);
$sealed = Crypto::seal($key, 'bvn:22212345678', 'user-1');
check('sealed format', (bool) preg_match('/\Alofe1\.[A-Za-z0-9+\/]+=*\.[A-Za-z0-9+\/]+=*\z/', $sealed), $sealed);
eq('open round trip', Crypto::open($key, $sealed, 'user-1'), 'bvn:22212345678');
check('wrong aad fails', $lofThrows(static fn () => Crypto::open($key, $sealed, 'user-2')));
check('wrong key fails', $lofThrows(static fn () => Crypto::open(str_repeat("\x08", 32), $sealed, 'user-1')));
check('truncated fails', $lofThrows(static fn () => Crypto::open($key, substr($sealed, 0, -4))));
check('garbage fails', $lofThrows(static fn () => Crypto::open($key, 'nope')));
check('short key fails', $lofThrows(static fn () => Crypto::seal('short', 'x')));
check('nonce differs', Crypto::seal($key, 'x') !== Crypto::seal($key, 'x'));
// a value sealed by Ruby OpenSSL (AES-256-GCM, key = 32 x 0x07, aad = "ctx") opens here
eq('cross-language open', Crypto::open($key, 'lofe1.AAECAwQFBgcICQoL.cOSFHHIptSYRaui4tw45KlSpQMuQU7aSHw==', 'ctx'), 'hello lof');

section('lof client');
$reset();
$script([]);
$lj = $mk();
$lj->lof->status();
$lj->lof->overview();
$lj->lof->assess(['event' => 'transfer', 'event_id' => 'evt-1', 'amount_kobo' => 250000]);
$lj->lof->outcome('asm_1', 'fraud');
$lj->lof->assessments('deny', 'login', 10, 20);
$lj->lof->check([['kind' => 'bvn', 'token' => 'lofh1_x']], ['102.89.33.7']);
$lj->lof->report(['kind' => 'bvn', 'token' => 'lofh1_x', 'category' => 'mule']);
$lj->lof->reports();
$lj->lof->policyGet();
$lj->lof->policyPut(['deny' => 900]);
$lj->lof->posture(['schema' => 'lof.manifest/1']);
$lj->lof->postureLatest();
$lj->lof->ledgerSnapshot(['as_of' => '2026-12-20', 'bank_balance_kobo' => 100]);
$lj->lof->sweep(['from_ref' => 'a', 'to_ref' => 'b', 'amount_kobo' => 5]);
$lj->lof->ledger();
$rq = $reqs();
eq('lof routes', array_map(static fn ($q) => $q['method'] . ' ' . $q['uri'], $rq), [
    'GET /api/v1/lof/status', 'GET /api/v1/lof/overview', 'POST /api/v1/lof/assess', 'POST /api/v1/lof/assessments/asm_1/outcome',
    'GET /api/v1/lof/assessments?decision=deny&event=login&limit=10&offset=20', 'POST /api/v1/lof/consortium/check',
    'POST /api/v1/lof/consortium/reports', 'GET /api/v1/lof/consortium/reports', 'GET /api/v1/lof/policy', 'PUT /api/v1/lof/policy',
    'POST /api/v1/lof/posture', 'GET /api/v1/lof/posture', 'POST /api/v1/lof/ledger/snapshots', 'POST /api/v1/lof/ledger/sweeps', 'GET /api/v1/lof/ledger',
]);
eq('lof bearer', $rq[0]['authorization'], 'Bearer ' . $fakeKey);
eq('assess idempotency key is the event id', $rq[2]['idempotency_key'], 'evt-1');
eq('assess body kobo stays int', $rq[2]['body']['amount_kobo'], 250000);
eq('check body', $rq[5]['body'], ['identifiers' => [['kind' => 'bvn', 'token' => 'lofh1_x']], 'ips' => ['102.89.33.7']]);
$writeKeys = array_map(static fn ($i) => $rq[$i]['idempotency_key'], [3, 5, 6, 9, 10, 12, 13]);
check('every write has a key', !in_array(null, $writeKeys, true) && !in_array('', $writeKeys, true));
eq('write keys are unique', count(array_unique($writeKeys)), count($writeKeys));
eq('reads have no idempotency key', [$rq[0]['idempotency_key'], $rq[14]['idempotency_key']], [null, null]);

$reset();
$script(['POST /api/v1/lof/assess' => [[503, ['error' => ['code' => 'busy', 'message' => 'x']]], [503, ['error' => ['code' => 'busy', 'message' => 'x']]], [200, ['assessment_id' => 'asm_1', 'decision' => 'allow']]]]);
$res = $mk()->lof->assess(['event' => 'login', 'event_id' => 'e-9']);
eq('write retried to success', $res['decision'], 'allow');
$rq = $reqs();
eq('3 attempts', count($rq), 3);
eq('same key on every attempt', array_unique(array_column($rq, 'idempotency_key')), ['e-9']);

$reset();
$script(['POST /api/v1/lof/assess' => [[402, ['error' => ['code' => 'plan_required', 'message' => 'Subscribe to LOF.']]]]]);
try {
    $mk()->lof->assess(['event' => 'login']);
    check('402 throws', false);
} catch (ApiError $e) {
    eq('402 code', $e->errorCode(), 'plan_required');
    eq('402 not retried', count($reqs()), 1);
}
$reset();
$script(['POST /api/v1/lof/ledger/sweeps' => [[500, ['error' => ['code' => 'boom', 'message' => 'x']]]]]);
try {
    $mk()->lof->sweep(['amount_kobo' => 1]);
    check('500 throws', false);
} catch (ApiError $e) {
    eq('gives up after 3 tries', count($reqs()), 3);
}
$reset();
$script([]);
check('float kobo refused', $lofThrows(static fn () => $mk()->lof->sweep(['amount_kobo' => 12.5])));
check('nested float kobo refused', $lofThrows(static fn () => $mk()->lof->ledgerSnapshot(['accounts' => [['ref' => 'a', 'balance_kobo' => 1.0]]])));
check('bad assessment id refused', $lofThrows(static fn () => $mk()->lof->outcome('../x', 'fraud')));
check('bad outcome refused', $lofThrows(static fn () => $mk()->lof->outcome('asm_1', 'maybe')));
eq('refusals send nothing', count($reqs()), 0);

require __DIR__ . '/lof2_test.php';
