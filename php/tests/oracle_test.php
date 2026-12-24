<?php
declare(strict_types=1);

// Included by run.php (uses its capture server and check helpers).
use Linearjeph\Prophecy\Cli;
use Linearjeph\Prophecy\OracleDate;
use Linearjeph\Prophecy\OracleGroup;
use Linearjeph\Prophecy\ProphecyException;

$reply = static function (int $status, string $body) use ($capDir): void {
    file_put_contents($capDir . '/oracle', json_encode(['status' => $status, 'body' => $body]));
};
$full = '{"tool":"future.tool","title":"T","version":"1.9.0","summary":"s","brand_new_field":{"x":1},'
    . '"plain":{"what":"W","means":"M","next":"N","trust":"Tr","later":1,"words":[{"term":"a","meaning":"b","later":2}]},'
    . '"sections":[{"title":"S","kind":"new_kind","data":{},"later":1}]}';

section('oracle');
reset_capture();
$reply(200, $full);
$c = client();
$at = new DateTimeImmutable('2027-01-31T14:30:05+01:00');
$res = $c->oracle('future.tool', ['at' => $at, 'on' => new OracleDate($at), 'list' => [['at' => $at]]], true);
eq('plain trust', $res->plain?->trust, 'Tr');
eq('new section kind kept', $res->sections[0]['kind'], 'new_kind');
eq('unknown field kept in raw', $res->raw['brand_new_field'], ['x' => 1]);
$rq = captured()[0];
eq('oracle path', $rq['path'], '/api/v1/prophecy/sdk/oracle');
eq('oracle bearer', $rq['authorization'], 'Bearer ljp_sk_secret');
$iso = '2027-01-31T14:30:05+01:00';
eq('oracle body and dates', $rq['body'], ['tool' => 'future.tool', 'input' => ['at' => $iso, 'on' => '2027-01-31', 'list' => [['at' => $iso]]], 'save' => true]);

reset_capture();
$reply(200, '{"summary":"s"}');
eq('no plain', $c->ask('Should I raise my price?')->plain, null);
eq('ask body', captured()[0]['body'], ['tool' => 'start.ask', 'input' => ['question' => 'Should I raise my price?']]);
$n = 0;
foreach (OracleGroup::TOOLS as $group => $names) {
    foreach ($names as $name) {
        reset_capture();
        $method = lcfirst(str_replace('_', '', ucwords($name, '_')));
        $c->$group()->$method();
        if ((captured()[0]['body']['tool'] ?? '') !== "$group.$name") {
            check("helper $group.$name", false);
        }
        $n++;
    }
}
eq('all helpers', $n, 134);
reset_capture();
$c->quantum()->similarDays();
$c->physics()->flow();
$c->ask(topic: 'runway');
eq('quantum, physics, topic', [captured()[0]['body']['tool'], captured()[1]['body']['tool'], captured()[2]['body']['input']], ['quantum.similar_days', 'physics.flow', ['topic' => 'runway']]);

foreach ([400 => 1, 402 => 1, 429 => 3] as $status => $calls) {
    reset_capture();
    $reply($status, '{"error":{"code":"some_code","message":"Question: is required."}}');
    try {
        client(['retries' => 2])->ask('private-words');
        check("$status throws", false);
    } catch (ProphecyException $e) {
        eq("$status error", [$e->status(), $e->errorCode(), $e->getMessage()], [$status, 'some_code', "HTTP $status: Question: is required."]);
    }
    eq("$status attempts", count(captured()), $calls);
}
foreach ([[400, 'echo private-words'], [200, '<html>private-words']] as [$status, $body]) {
    $reply($status, $body);
    try {
        $c->ask('private-words');
        check('bad body throws', false);
    } catch (ProphecyException $e) {
        check("no input in error ($status)", !str_contains($e->getMessage(), 'private') && !str_contains($e->getMessage(), 'ljp_sk'));
    }
}

reset_capture();
$reply(200, '{"tools":[{"key":"future.tool","basis":"framework","title":"F","later":1}]}');
eq('tools', $c->oracleTools()['tools'][0]['key'], 'future.tool');
eq('tools sends no key', [captured()[0]['authorization'], captured()[0]['x_lj_key']], [null, null]);

section('decisions and idempotency');
$reply(200, '{"decision":{"id":7,"new":1},"decisions":[]}');
$once = static function (callable $f) use ($capDir): array {
    reset_capture();
    file_put_contents($capDir . '/fail_idem', '1');
    $f();
    return [file_get_contents($capDir . '/failed_idem'), captured()[0]];
};
$day = new DateTimeImmutable('2027-01-31T23:00:00+01:00');
[$first, $rq] = $once(static fn () => $c->createDecision(['title' => 't', 'review_on' => $day]));
check('create key reused on retry', strlen($first) === 32 && $rq['idem'] === $first);
eq('create sends a day', $rq['body'], ['title' => 't', 'review_on' => '2027-01-31']);
[$second] = $once(static fn () => $c->createDecision(['title' => 't']));
check('new key per call', $second !== $first);
[$first, $rq] = $once(static fn () => $c->oracle('x.y', [], true));
check('oracle save key reused', strlen($first) === 32 && $rq['idem'] === $first);
[$first, $rq] = $once(static fn () => $c->createDecision(['title' => 't'], 'mine-1'));
eq('own key (decision)', [$first, $rq['idem']], ['mine-1', 'mine-1']);
[$first, $rq] = $once(static fn () => $c->oracle('x.y', [], true, 'mine-2'));
eq('own key (oracle)', [$first, $rq['idem']], ['mine-2', 'mine-2']);
reset_capture();
$c->ask('q', ['tarot']);
eq('traditions', captured()[0]['body']['input'], ['question' => 'q', 'traditions' => ['tarot']]);
eq('no key without save', captured()[0]['idem'], null);
reset_capture();
$c->oracle('x.y', [], false, 'mine-3');
eq('own key not sent without save', captured()[0]['idem'], null);
reset_capture();
$c->ask('q', ['tarot']);
reset_capture();
$c->decisions('due');
$c->updateDecision(7, ['actual' => 3]);
eq('list uri', captured()[0]['uri'], '/api/v1/prophecy/sdk/decisions?status=due');
eq('update', [captured()[1]['method'], captured()[1]['uri'], captured()[1]['body']], ['PATCH', '/api/v1/prophecy/sdk/decisions/7', ['actual' => 3]]);
foreach ([static fn () => $c->createDecision([], "a b"), static fn () => $c->createDecision([], str_repeat('a', 201)), static fn () => $c->updateDecision(0, [])] as $bad) {
    try {
        $bad();
        check('bad argument rejected', false);
    } catch (ProphecyException) {
        check('bad argument rejected', true);
    }
}

$reply(200, '{"tools":[{"key":"future.tool","basis":"framework","title":"F"}]}');
putenv('LINEARJEPH_SECRET_KEY=ljp_sk_secret');
putenv("LINEARJEPH_ENDPOINT=$endpoint");
$cli = static function (array $args, string $stdin = ''): array {
    [$o, $e, $i] = [fopen('php://memory', 'w+'), fopen('php://memory', 'w+'), fopen('php://memory', 'w+')];
    fwrite($i, $stdin);
    rewind($i);
    $code = Cli::run($args, $o, $e, $i);
    rewind($o);
    rewind($e);
    return [$code, (string) stream_get_contents($o), (string) stream_get_contents($e)];
};
eq('cli tools', str_contains($cli(['oracle', 'tools'])[1], 'future.tool'), true);
$reply(200, $full);
$file = tempnam(sys_get_temp_dir(), 'oracle');
file_put_contents($file, '{"question":"q","empty":{}}');
foreach ([['-', '{"question":"q","empty":{}}'], [$file, '']] as [$src, $stdin]) {
    reset_capture();
    $reply(200, $full);
    [$code, $out] = $cli(['oracle', 'start.ask', '--input', $src], $stdin);
    check("cli plain output from $src", $code === 0 && str_contains($out, 'What it means: M') && str_contains($out, '  a: b') && !str_contains($out, 'brand_new_field'), $out);
    eq('cli input sent', captured()[0]['body']['input'], ['question' => 'q', 'empty' => []]);
}
unlink($file);
check('cli --json', str_contains($cli(['oracle', 'future.tool', '--json'])[1], 'brand_new_field'));
foreach (['private-words', '["private-words"]'] as $bad) {
    [$code, , $err] = $cli(['oracle', 'start.ask', '--input', '-'], $bad);
    check('cli bad input', $code === 1 && !str_contains($err, 'private'), $err);
}
eq('cli usage', $cli(['oracle'])[0], 2);
putenv('LINEARJEPH_SECRET_KEY');
putenv('LINEARJEPH_ENDPOINT');
