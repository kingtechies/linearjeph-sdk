<?php
declare(strict_types=1);

// Product API client tests. Included by run.php (uses its check/eq/section helpers); `php tests/products_test.php` also works.
if (!function_exists('check')) {
    require __DIR__ . '/../src/autoload.php';
    $passed = 0;
    $failed = 0;
    function check(string $name, bool $ok, string $detail = ''): void
    {
        global $passed, $failed;
        $ok ? $passed++ : $failed++;
        echo ($ok ? '  ok   ' : '  FAIL ') . $name . ($ok || $detail === '' ? '' : " -- $detail") . "\n";
    }
    function eq(string $name, mixed $got, mixed $want): void
    {
        check($name, $got === $want, 'got ' . json_encode($got) . ' want ' . json_encode($want));
    }
    function section(string $s): void
    {
        echo "$s\n";
    }
    $standalone = true;
}

use LinearJeph\Products\ApiError;
use LinearJeph\Products\Client as LJ;

section('products client');

$pdir = sys_get_temp_dir() . '/products-cap-' . bin2hex(random_bytes(4));
mkdir($pdir);
$s = stream_socket_server('tcp://127.0.0.1:0', $en, $es);
$pport = (int) substr(strrchr(stream_socket_get_name($s, false), ':'), 1);
fclose($s);
$pproc = proc_open([PHP_BINARY, '-S', "127.0.0.1:$pport", __DIR__ . '/products_server.php'], [0 => ['pipe', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pp, __DIR__, ['PRODUCTS_CAPTURE' => $pdir, 'PATH' => getenv('PATH')]);
register_shutdown_function(static function () use ($pproc, $pdir): void {
    proc_terminate($pproc);
    foreach (glob($pdir . '/*') ?: [] as $f) {
        @unlink($f);
    }
    @rmdir($pdir);
});
for ($i = 0; $i < 100; $i++) {
    $c = @fsockopen('127.0.0.1', $pport, $e1, $e2, 0.1);
    if ($c) {
        fclose($c);
        break;
    }
    usleep(50000);
}

$fakeKey = 'ljk_' . 'test1234_' . str_repeat('x', 32);
$base = "http://127.0.0.1:$pport";
$script = static function (array $s) use ($pdir): void {
    foreach (glob($pdir . '/count-*') ?: [] as $f) {
        unlink($f);
    }
    file_put_contents($pdir . '/script.json', json_encode($s));
};
$reqs = static function () use ($pdir): array {
    $f = $pdir . '/requests.jsonl';
    return is_file($f) ? array_map(static fn($l) => json_decode($l, true), array_filter(explode("\n", (string) file_get_contents($f)))) : [];
};
$reset = static function () use ($pdir, $script): void {
    @unlink($pdir . '/requests.jsonl');
    $script([]);
};
$mk = static fn(array $o = []) => new LJ(apiKey: $fakeKey, baseUrl: $base, retries: $o['retries'] ?? 2, backoffMs: 1, pollInterval: 0.01, org: $o['org'] ?? null);

// construction
putenv('LJ_API_KEY');
$threw = false;
try {
    new LJ();
} catch (\InvalidArgumentException) {
    $threw = true;
}
check('missing key throws', $threw);
putenv("LJ_API_KEY=$fakeKey");
putenv('LJ_BASE_URL=http://example.invalid/');
$ref = new LJ();
eq('env key accepted', $ref instanceof LJ, true);
putenv('LJ_API_KEY');
putenv('LJ_BASE_URL');
eq('version', LJ::VERSION, '1.6.0');
check('Linearjeph prefix also autoloads', class_exists('Linearjeph\Products\ApiError'));

// headers + whoami
$reset();
$script(['GET /api/v1/apikeys/whoami' => [[200, ['organization' => ['id' => 1, 'name' => 'Acme'], 'scopes' => ['fix']]]]]);
$who = $mk()->whoami();
$r = $reqs()[0];
eq('whoami name', $who['organization']['name'], 'Acme');
eq('bearer header', $r['authorization'], "Bearer $fakeKey");
eq('user agent', $r['user_agent'], 'linearjeph-php/1.6.0');

// errors
$reset();
$script(['GET /api/v1/fixops/jobs/9' => [[404, ['error' => ['code' => 'not_found', 'message' => 'Job not found.']]]]]);
try {
    $mk()->fix->job(9);
    check('404 throws', false);
} catch (ApiError $e) {
    eq('error status', $e->status(), 404);
    eq('error code', $e->errorCode(), 'not_found');
    eq('error message', $e->getMessage(), 'Job not found.');
}
eq('404 not retried', count($reqs()), 1);

// GET retry on 503 then 200, honouring Retry-After
$reset();
$script(['GET /api/v1/fixops/overview' => [[503, ['error' => ['code' => 'busy', 'message' => 'x']], ['Retry-After' => '0']], [429, '{}'], [200, ['ok' => true]]]]);
$o = $mk()->fix->overview();
eq('retry succeeds', $o['ok'] ?? null, true);
eq('three attempts', count($reqs()), 3);

// GET gives up after three tries
$reset();
$script(['GET /api/v1/fixops/overview' => [[500, ['error' => ['code' => 'boom', 'message' => 'x']]]]]);
try {
    $mk()->fix->overview();
    check('gives up', false);
} catch (ApiError $e) {
    eq('final status', $e->status(), 500);
}
eq('exactly three tries', count($reqs()), 3);

// POST not retried
$reset();
$script(['POST /api/v1/fixops/jobs/3/cancel' => [[500, ['error' => ['code' => 'boom', 'message' => 'x']]]]]);
try {
    $mk()->fix->cancelJob(3);
} catch (ApiError) {
}
eq('post sent once', count($reqs()), 1);

// network error
$dead = new LJ(apiKey: $fakeKey, baseUrl: 'http://127.0.0.1:1', retries: 0, timeout: 1.0);
try {
    $dead->fix->overview();
    check('network error throws', false);
} catch (ApiError $e) {
    eq('network error status 0', $e->status(), 0);
}

// route map
$reset();
$lj = $mk(['org' => '7']);
$cases = [
    ['GET', '/api/v1/fixops/overview', fn() => $lj->fix->overview()],
    ['POST', '/api/v1/fixops/jobs', fn() => $lj->fix->createJob(['source_id' => 's', 'issue' => 'bug'])],
    ['GET', '/api/v1/fixops/jobs/3/events', fn() => $lj->fix->jobEvents(3, 9)],
    ['POST', '/api/v1/fixops/jobs/3/reject', fn() => $lj->fix->rejectJob(3, 'no')],
    ['POST', '/api/v1/fixops/jobs/3/rollback', fn() => $lj->fix->rollbackJob(3)],
    ['PATCH', '/api/v1/fixops/projects/2', fn() => $lj->fix->updateProject(2, ['deps_enabled' => true])],
    ['POST', '/api/v1/fixops/projects/2/review-now', fn() => $lj->fix->review(2)],
    ['POST', '/api/v1/fixops/projects/2/deps-now', fn() => $lj->fix->deps(2)],
    ['POST', '/api/v1/fixops/projects/2/tests-now', fn() => $lj->fix->tests(2, 4)],
    ['POST', '/api/v1/fixops/migrations/5/plan', fn() => $lj->fix->migrationPlan(5)],
    ['POST', '/api/v1/shield/vibe/projects/4/scan', fn() => $lj->shield->vibeScan(4)],
    ['GET', '/api/v1/shield/vibe/scans/8', fn() => $lj->shield->vibeScanDetail(8)],
    ['GET', '/api/v1/shield/secrets/findings', fn() => $lj->shield->secretFindings('open')],
    ['POST', '/api/v1/shield/pentest/targets/6/scan', fn() => $lj->shield->pentestScan(6)],
    ['POST', '/api/v1/shield/pentest/findings/6/retest', fn() => $lj->shield->pentestRetest(6)],
    ['GET', '/api/v1/shield/waf/domains/6/events', fn() => $lj->shield->wafEvents(6)],
    ['POST', '/api/v1/security/scans', fn() => $lj->shield->securityScan(6)],
    ['POST', '/api/v1/opsagent/incidents/2/resolve', fn() => $lj->ops->resolveIncident(2)],
    ['POST', '/api/v1/opsagent/cost/analyse', fn() => $lj->ops->costAnalyse()],
    ['GET', '/api/v1/opsagent/managed-db', fn() => $lj->ops->managedDatabases()],
    ['GET', '/api/v1/backups/agent/targets', fn() => $lj->ops->backupTargets()],
    ['POST', '/api/v1/backups/agent/targets/3/drill', fn() => $lj->ops->runDrill(3)],
    ['GET', '/api/v1/backups/agent/targets/3/runs', fn() => $lj->ops->backupRuns(3)],
    ['GET', '/api/v1/endpoints/endpoints', fn() => $lj->models->endpoints()],
    ['POST', '/api/v1/endpoints/endpoints/1/suspend', fn() => $lj->models->endpointAction(1, 'suspend')],
    ['GET', '/api/v1/agentcloud/private/endpoints/1/logs', fn() => $lj->models->privateLogs(1)],
    ['GET', '/api/v1/agentcloud/finetune/jobs', fn() => $lj->models->finetuneJobs()],
    ['GET', '/api/v1/agentcloud/agents/1/runs/9', fn() => $lj->agents->run(1, 9)],
    ['POST', '/api/v1/agentcloud/agents/1/run', fn() => $lj->agents->action(1, 'run', ['q' => 1])],
    ['POST', '/api/v1/comply/compliance/recheck', fn() => $lj->comply->recheck()],
    ['GET', '/api/v1/comply/compliance/tasks', fn() => $lj->comply->tasks()],
];
foreach ($cases as [$m, $p, $fn]) {
    $fn();
}
$got = $reqs();
$allOk = true;
foreach ($cases as $i => [$m, $p]) {
    $okRow = ($got[$i]['method'] ?? '') === $m && ($got[$i]['path'] ?? '') === $p;
    $allOk = $allOk && $okRow;
    if (!$okRow) {
        check("route $m $p", false, 'got ' . ($got[$i]['method'] ?? '?') . ' ' . ($got[$i]['path'] ?? '?'));
    }
}
check('all ' . count($cases) . ' routes use the right method and path', $allOk);
eq('create job body', $got[1]['body'], ['source_id' => 's', 'issue' => 'bug']);
eq('json content type', $got[1]['content_type'], 'application/json');
check('org query sent', str_contains($got[2]['uri'], 'org=7') && str_contains($got[2]['uri'], 'after=9'), $got[2]['uri']);
eq('reject reason', $got[3]['body'], ['reason' => 'no']);
eq('tests max_files', $got[8]['body'], ['max_files' => 4]);
eq('agent run input', $got[28]['body'], ['input' => ['q' => 1]]);

// generic request, empty, non json, list
$reset();
$script([
    'GET /api/v1/market/catalog' => [[200, ['results' => [1]]]],
    'POST /api/v1/x/empty' => [[204, '']],
    'GET /api/v1/x/text' => [[200, "not json\n", ['Content-Type' => 'text/plain']]],
    'GET /api/v1/x/list' => [[200, '[1,2]']],
]);
eq('generic request', $mk()->request('get', '/api/v1/market/catalog', null, ['q' => 'a b'])['results'], [1]);
eq('empty body is []', $mk()->request('POST', '/api/v1/x/empty', []), []);
eq('text is raw', $mk()->request('GET', '/api/v1/x/text')['raw'], "not json\n");
eq('list wrapped in data', $mk()->request('GET', '/api/v1/x/list')['data'], [1, 2]);
check('query encoded', str_contains($reqs()[0]['uri'], 'q=a%20b') || str_contains($reqs()[0]['uri'], 'q=a+b'));

// downloads
$reset();
$script(['GET /api/v1/fixops/jobs/2/patch' => [[200, "--- a\n+++ b\n", ['Content-Type' => 'text/x-diff']]]]);
eq('patch text', $mk()->fix->jobPatch(2), "--- a\n+++ b\n");

// fix wait
$reset();
$script(['GET /api/v1/fixops/jobs/5' => [[200, ['id' => 5, 'status' => 'patching']], [200, ['id' => 5, 'status' => 'testing']], [200, ['id' => 5, 'status' => 'pr_open']]]]);
$job = $mk()->fix->wait(5, 5);
eq('wait returns final job', $job['status'], 'pr_open');
eq('wait polled three times', count($reqs()), 3);
$reset();
$script(['GET /api/v1/fixops/jobs/5' => [[200, ['id' => 5, 'status' => 'patching']]]]);
try {
    $mk()->fix->wait(5, 0.05);
    check('wait times out', false);
} catch (\RuntimeException $e) {
    check('wait times out', !($e instanceof ApiError));
}

// shield gate + wait
$lj = $mk();
$scan = ['findings' => [['severity' => 'low'], ['severity' => 'high'], ['severity' => 'critical'], ['severity' => 'info']]];
eq('gate default high', count($lj->shield->gate($scan)), 2);
eq('gate critical', count($lj->shield->gate($scan, 'critical')), 1);
eq('gate low', count($lj->shield->gate($scan, 'low')), 3);
eq('gate medium', count($lj->shield->gate($scan, 'Medium')), 2);
$threw = false;
try {
    $lj->shield->gate($scan, 'severe');
} catch (\InvalidArgumentException) {
    $threw = true;
}
check('gate rejects unknown severity', $threw);
$reset();
$script(['GET /api/v1/shield/vibe/scans/8' => [[200, ['id' => 8, 'status' => 'running']], [200, ['id' => 8, 'status' => 'done', 'findings' => []]]]]);
eq('waitVibeScan', $lj->shield->waitVibeScan(8, 5)['status'], 'done');

// email
$reset();
$script([
    'POST /api/v1/email/send' => [[200, ['id' => 'm1', 'status' => 'queued']]],
    'GET /api/v1/email/domains' => [[200, ['results' => [['id' => 1, 'name' => 'acme.com']]]]],
    'POST /api/v1/email/domains' => [[200, ['id' => 2, 'name' => 'x.com', 'records' => []]]],
    'GET /api/v1/email/domains/2' => [[200, ['id' => 2]]],
    'POST /api/v1/email/domains/2/verify' => [[200, ['id' => 2, 'status' => 'verified']]],
    'POST /api/v1/email/domains/2/auto-dns' => [[200, ['id' => 2]]],
    'DELETE /api/v1/email/domains/2' => [[200, ['ok' => true]]],
    'GET /api/v1/email/messages' => [[200, ['results' => []]]],
    'GET /api/v1/email/messages/m1' => [[200, ['id' => 'm1']]],
    'GET /api/v1/email/usage' => [[200, ['plan' => 'starter']]],
]);
$em = $mk();
$attFile = sys_get_temp_dir() . '/lj-att-' . bin2hex(random_bytes(3)) . '.txt';
file_put_contents($attFile, 'hello');
$res = $em->email->send([
    'from' => 'Acme <hi@acme.com>', 'to' => ['a@x.com', 'b@x.com'], 'cc' => 'c@x.com', 'reply_to' => 'r@acme.com', 'subject' => 'Hi',
    'html' => '<p>x</p>', 'text' => 'x', 'headers' => ['X-A' => '1'], 'tags' => [['name' => 'k', 'value' => 'v']],
    'attachments' => [$attFile, ['filename' => 'raw.bin', 'data' => "\x00\x01"], ['filename' => 'done.txt', 'content' => 'ZG9uZQ==']],
    'idempotency_key' => 'order-42',
]);
@unlink($attFile);
eq('email send answer', $res, ['id' => 'm1', 'status' => 'queued']);
$r = $reqs()[0];
eq('email send path', $r['path'], '/api/v1/email/send');
eq('idempotency header', $r['idempotency_key'], 'order-42');
eq('email from', $r['body']['from'], 'Acme <hi@acme.com>');
eq('email to list', $r['body']['to'], ['a@x.com', 'b@x.com']);
eq('email reply_to', $r['body']['reply_to'], 'r@acme.com');
eq('attachment file base64', base64_decode($r['body']['attachments'][0]['content']), 'hello');
eq('attachment file name', str_ends_with($r['body']['attachments'][0]['filename'], '.txt'), true);
eq('attachment bytes base64', base64_decode($r['body']['attachments'][1]['content']), "\x00\x01");
eq('attachment ready base64', $r['body']['attachments'][2]['content'], 'ZG9uZQ==');
eq('no bcc when empty', array_key_exists('bcc', $r['body']), false);
$em->email->send(['from' => 'a@acme.com', 'to' => 'b@x.com', 'subject' => 's', 'text' => 't']);
eq('no idempotency header without key', $reqs()[1]['idempotency_key'], null);
eq('email domains list', $em->email->domains->list()['results'][0]['name'], 'acme.com');
eq('email domain create', $em->email->domains->create('x.com')['id'], 2);
$em->email->domains->get(2);
eq('email domain verify', $em->email->domains->verify(2)['status'], 'verified');
$em->email->domains->autoDns(2);
$em->email->domains->delete(2);
$em->email->messages->list('bounced', 5, 10);
$em->email->messages->get('m1');
eq('email usage', $em->email->usage()['plan'], 'starter');
$paths = array_map(static fn($q) => $q['method'] . ' ' . $q['uri'], $reqs());
eq('email routes', array_slice($paths, 2), ['GET /api/v1/email/domains', 'POST /api/v1/email/domains', 'GET /api/v1/email/domains/2',
    'POST /api/v1/email/domains/2/verify', 'POST /api/v1/email/domains/2/auto-dns', 'DELETE /api/v1/email/domains/2',
    'GET /api/v1/email/messages?status=bounced&limit=5&offset=10', 'GET /api/v1/email/messages/m1', 'GET /api/v1/email/usage']);
$reset();
$script(['POST /api/v1/email/send' => [[422, ['error' => ['code' => 'domain_not_verified', 'message' => 'Verify acme.com first.']]]]]);
try {
    $mk()->email->send(['from' => 'a@acme.com', 'to' => 'b@x.com', 'subject' => 's', 'text' => 't']);
    check('send 422 throws', false);
} catch (ApiError $e) {
    eq('send error code', $e->errorCode(), 'domain_not_verified');
    eq('send error status', $e->status(), 422);
    check('rejected code listed', in_array($e->errorCode(), \LinearJeph\Products\Email::REJECTED_CODES, true));
}
eq('send not retried', count($reqs()), 1);
$threw = false;
try {
    \LinearJeph\Products\Email::encodeAttachment('/nonexistent/file');
} catch (\InvalidArgumentException) {
    $threw = true;
}
check('missing attachment file throws', $threw);

// cards
$reset();
$cardRow = ['id' => 7, 'last4' => '6610', 'balance' => '42.00', 'currency' => 'USD'];
$script([
    'GET /api/v1/cards' => [[200, [$cardRow]], [200, ['results' => [$cardRow]]]],
    'GET /api/v1/cards/7' => [[200, $cardRow]],
    'GET /api/v1/cards/7/transactions' => [[200, ['results' => [['id' => 1]]]]],
    'POST /api/v1/x/order' => [[201, ['id' => 9, 'status' => 'paid']]],
    'POST /api/v1/x/approve' => [[202, ['status' => 'approval_pending', 'approval' => 31]]],
]);
$cd = $mk();
eq('cards list bare list wrapped', $cd->cards->list(), ['results' => [$cardRow]]);
eq('cards list results kept', $cd->cards->list()['results'][0]['id'], 7);
eq('cards get', $cd->cards->get(7)['last4'], '6610');
eq('cards transactions', $cd->cards->transactions(7, 5, 10)['results'][0]['id'], 1);
$all = $reqs();
eq('cards auth header', $all[0]['authorization'], 'Bearer ' . $fakeKey);
eq('cards transactions uri', $all[3]['uri'], '/api/v1/cards/7/transactions?limit=5&offset=10');
$threw = false;
try {
    $cd->cards->get('../x');
} catch (\InvalidArgumentException) {
    $threw = true;
}
check('cards bad id throws', $threw);
check('cards has no write methods', !method_exists($cd->cards, 'create') && !method_exists($cd->cards, 'fund') && !method_exists($cd->cards, 'reveal') && !method_exists($cd->cards, 'close'));
$paid = $cd->cards->pay('/api/v1/x/order', ['sku' => 's'], 7);
eq('pay answer', $paid, ['id' => 9, 'status' => 'paid']);
$last = array_slice($reqs(), -1)[0];
eq('pay body', $last['body'], ['sku' => 's', 'pay_with' => 'ljcard', 'ljcard_id' => 7]);
$pend = $cd->cards->pay('/api/v1/x/approve', [], 7);
check('pay 202 is ApprovalPending', $pend instanceof \LinearJeph\Products\ApprovalPending && $pend->approval === 31);
$reset();
$script(['GET /api/v1/cards' => [[403, ['error' => ['code' => 'scope_denied', 'message' => 'Key lacks scope cards.']]]]]);
try {
    $mk()->cards->list();
    check('cards 403 throws', false);
} catch (ApiError $e) {
    eq('cards error code', $e->errorCode(), 'scope_denied');
}

require __DIR__ . '/lof_test.php';

if (!empty($standalone)) {
    echo "\n$passed passed, $failed failed\n";
    exit($failed === 0 ? 0 : 1);
}
