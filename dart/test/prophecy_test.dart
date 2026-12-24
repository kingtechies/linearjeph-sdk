import 'dart:convert';
import 'dart:io';

import 'package:linearjeph_lof/prophecy_server.dart';
import 'package:test/test.dart';

typedef Seen = ({String method, String uri, String? auth, String body, String? key});

void main() {
  late HttpServer server;
  late ProphecyClient client;
  final seen = <Seen>[];
  var status = 200;
  var fail = 0;
  var reply = '{}';

  setUp(() async {
    seen.clear();
    status = 200;
    fail = 0;
    reply = '{"summary":"s"}';
    server = await HttpServer.bind('127.0.0.1', 0);
    server.listen((r) async {
      final body = await utf8.decoder.bind(r).join();
      seen.add((
        method: r.method,
        uri: r.uri.toString(),
        auth: r.headers.value('authorization'),
        body: body,
        key: r.headers.value('idempotency-key')
      ));
      r.response.statusCode = fail-- > 0 ? 503 : status;
      r.response.write(reply);
      await r.response.close();
    });
    client = ProphecyClient('ljp_sk_secret',
        baseUrl: 'http://127.0.0.1:${server.port}',
        maxRetries: 2,
        baseDelay: const Duration(milliseconds: 1));
  });

  tearDown(() async {
    client.close();
    await server.close(force: true);
  });

  test('unknown tool, unknown fields and dates', () async {
    reply = '{"tool":"future.tool","version":"1.9.0","new_field":{"x":1},'
        '"plain":{"what":"W","means":"M","next":"N","trust":"T","later":1,'
        '"words":[{"term":"a","meaning":"b","later":2}]},'
        '"sections":[{"kind":"new_kind","later":1}]}';
    final at = DateTime.utc(2027, 1, 31, 14, 30, 5, 123);
    final r = await client.oracle('future.tool',
        input: {'at': [at], 'on': OracleDate(at)}, save: true);
    expect(r.plain!.trust, 'T');
    expect(r.plain!.words.single.term, 'a');
    expect((r.sections.single as Map)['kind'], 'new_kind');
    expect(r.raw['new_field'], {'x': 1});
    expect(seen.single.uri, '/api/v1/prophecy/sdk/oracle');
    expect(seen.single.auth, 'Bearer ljp_sk_secret');
    expect(jsonDecode(seen.single.body), {
      'tool': 'future.tool',
      'save': true,
      'input': {'at': ['2027-01-31T14:30:05+00:00'], 'on': '2027-01-31'}
    });
  });

  test('quantum, physics and topic', () async {
    await client.oracle(ToolKeys.quantumSimilarDays);
    await client.oracle(ToolKeys.physicsFlow);
    await client.ask(null, topic: 'runway');
    expect((jsonDecode(seen[0].body) as Map)['tool'], 'quantum.similar_days');
    expect((jsonDecode(seen[1].body) as Map)['tool'], 'physics.flow');
    expect((jsonDecode(seen[2].body) as Map)['input'], {'topic': 'runway'});
  });

  test('ask, report, refresh, live and catalogue', () async {
    expect((await client.ask('Should I raise my price?')).plain, isNull);
    await client.report('revenue');
    await client.refresh();
    await client.live();
    await client.oracleTools();
    expect(jsonDecode(seen[0].body), {
      'tool': ToolKeys.startAsk,
      'input': {'question': 'Should I raise my price?'}
    });
    expect(seen[1].uri, '/api/v1/prophecy/sdk/report?section=revenue');
    expect((seen[2].method, seen[2].body), ('POST', '{}'));
    expect(seen[3].uri, '/api/v1/prophecy/sdk/live');
    expect(seen[4].auth, isNull);
  });

  for (final (code, calls) in [(400, 1), (402, 1), (429, 3)]) {
    test('error $code', () async {
      status = code;
      reply = '{"error":{"code":"some_code","message":"Question: is required."}}';
      await expectLater(
          client.ask('private-words'),
          throwsA(isA<ProphecyException>()
              .having((e) => (e.status, e.code, e.message), 'fields',
                  (code, 'some_code', 'Question: is required.'))));
      expect(seen.length, calls);
    });
  }

  test('errors never repeat input', () async {
    for (final (code, body) in [(400, 'echo private-words'), (200, '<html>private-words')]) {
      status = code;
      reply = body;
      await expectLater(client.ask('private-words'),
          throwsA(predicate((e) => !'$e'.contains('private'))));
    }
    await expectLater(client.oracle('x', input: {'a': double.nan}),
        throwsA(isA<ProphecyException>()));
  });

  test('decisions, idempotency and traditions', () async {
    reply = '{"decision":{"id":7,"new":1}}';
    Future<List<String?>> once(Future<Object?> Function() call) async {
      seen.clear();
      fail = 1;
      await call();
      return [for (final s in seen) s.key];
    }

    final d = {'review_on': DateTime(2027, 1, 31, 23)};
    final a = await once(() => client.createDecision(d));
    expect(jsonDecode(seen[0].body), {'review_on': '2027-01-31'});
    final b = await once(() => client.createDecision(d));
    expect(a, [a[0], a[0]]);
    expect(a[0], hasLength(32));
    expect(b[0], isNot(a[0]));
    final s = await once(() => client.oracle('x.y', save: true));
    expect(s, [s[0], s[0]]);
    expect(s[0], isNotNull);
    expect(await once(() => client.createDecision(d, idempotencyKey: 'mine-1')), ['mine-1', 'mine-1']);
    expect(await once(() => client.oracle('x.y', save: true, idempotencyKey: 'mine-2')), ['mine-2', 'mine-2']);
    expect(await once(() => client.oracle('x.y', idempotencyKey: 'mine-3')), [null, null]);
    await once(() => client.ask('q', traditions: ['tarot']));
    expect((jsonDecode(seen[0].body) as Map)['input'], {'question': 'q', 'traditions': ['tarot']});
    await once(() => client.decisions('due'));
    expect(seen[0].uri, '/api/v1/prophecy/sdk/decisions?status=due');
    await once(() => client.updateDecision(7, {'actual': 3}));
    expect((seen[0].method, seen[0].uri, seen[0].body),
        ('PATCH', '/api/v1/prophecy/sdk/decisions/7', '{"actual":3}'));
    for (final bad in ['a b', 'a\n', 'a' * 201]) {
      await expectLater(client.createDecision(d, idempotencyKey: bad), throwsArgumentError);
    }
    await expectLater(client.updateDecision(0, d), throwsArgumentError);
  });

  test('guards', () {
    expect(() => ProphecyClient(' '), throwsArgumentError);
    expect(() => ProphecyClient('k', baseUrl: 'http://example.com'), throwsArgumentError);
  });
}
