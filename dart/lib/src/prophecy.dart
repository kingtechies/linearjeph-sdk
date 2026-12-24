import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'prophecy_tools.dart';

const _toolsPath = 'oracle/tools';
const _inFlutter = bool.fromEnvironment('dart.library.ui');

/// An error from Prophecy. [status] is 0 for network and response failures.
/// It never contains the key or your input.
class ProphecyException implements Exception {
  ProphecyException(this.status, this.code, this.message);
  final int status;
  final String code;
  final String message;

  @override
  String toString() => 'ProphecyException $status $code: $message';
}

/// A day, sent as `2027-01-31`. A [DateTime] is sent as date and time.
class OracleDate {
  OracleDate(this.date);
  final DateTime date;

  String toJson() => '${_pad(date.year, 4)}-${_pad(date.month)}-${_pad(date.day)}';
}

String _pad(int n, [int width = 2]) => n.toString().padLeft(width, '0');

String _dateTime(DateTime t) {
  final m = t.timeZoneOffset.inMinutes;
  return '${OracleDate(t).toJson()}T${_pad(t.hour)}:${_pad(t.minute)}:'
      '${_pad(t.second)}${m < 0 ? '-' : '+'}${_pad(m.abs() ~/ 60)}:'
      '${_pad(m.abs() % 60)}';
}

Object? _wire(Object? v) => switch (v) {
      DateTime t => _dateTime(t),
      OracleDate d => d.toJson(),
      Map<Object?, Object?> m => {for (final e in m.entries) '${e.key}': _wire(e.value)},
      Iterable<Object?> i => [for (final x in i) _wire(x)],
      _ => v,
    };

String _text(Object? v) => v is String ? v : '';
List<Object?> _list(Object? v) => v is List ? v : const [];

/// A result in everyday words. [trust] says how far to rely on it.
class OraclePlain {
  OraclePlain._(Map<String, Object?> m)
      : what = _text(m['what']),
        means = _text(m['means']),
        next = _text(m['next']),
        trust = _text(m['trust']),
        words = [
          for (final w in _list(m['words']).whereType<Map<Object?, Object?>>())
            (term: _text(w['term']), meaning: _text(w['meaning']))
        ];
  final String what, means, next, trust;
  final List<({String term, String meaning})> words;
}

/// What every oracle tool returns. Unknown fields are kept in [raw].
class OracleResult {
  OracleResult._(this.raw);

  /// The whole answer, including fields added after this release.
  final Map<String, Object?> raw;

  String get tool => _text(raw['tool']);
  String get title => _text(raw['title']);

  /// evidence, framework or tradition.
  String get basis => _text(raw['basis']);
  String get note => _text(raw['note']);
  String get version => _text(raw['version']);

  /// Null when the server sends none.
  OraclePlain? get plain => switch (raw['plain']) {
        Map<String, Object?> m => OraclePlain._(m),
        _ => null,
      };
  String get summary => _text(raw['summary']);
  List<Object?> get sections => _list(raw['sections']);
  List<Object?> get actions => _list(raw['actions']);
  List<Object?> get sources => _list(raw['sources']);
  String get confidence => _text(raw['confidence']);
  List<Object?> get limits => _list(raw['limits']);
  Map<String, Object?> get data => switch (raw['data']) {
        Map<String, Object?> m => m,
        _ => const {},
      };
}

/// Server-side client: report, refresh, live and the oracle tools. Requests are
/// retried on 429, 5xx and network errors with backoff, honouring Retry-After.
class ProphecyClient {
  ProphecyClient(
    String secretKey, {
    String baseUrl = 'https://linearjeph.cc',
    this.maxRetries = 3,
    this.timeout = const Duration(seconds: 15),
    this.baseDelay = const Duration(milliseconds: 250),
  })  : _key = secretKey.trim(),
        _base = baseUrl.trim().replaceAll(RegExp(r'/+$'), '') {
    if (_inFlutter || Platform.isAndroid || Platform.isIOS) {
      throw UnsupportedError(
          'ProphecyClient is for servers only: a secret key must never ship in an app');
    }
    if (_key.isEmpty) {
      throw ArgumentError('secret key required (LINEARJEPH_SECRET_KEY)');
    }
    final u = Uri.tryParse(_base);
    final local = u != null && const ['localhost', '127.0.0.1', '::1'].contains(u.host);
    if (u == null || !(u.scheme == 'https' || (local && u.scheme == 'http'))) {
      throw ArgumentError('base url must be https (http is allowed for localhost only)');
    }
  }

  /// Reads LINEARJEPH_SECRET_KEY and optional LINEARJEPH_ENDPOINT.
  factory ProphecyClient.fromEnv() => ProphecyClient(
        Platform.environment['LINEARJEPH_SECRET_KEY'] ?? '',
        baseUrl: Platform.environment['LINEARJEPH_ENDPOINT'] ?? 'https://linearjeph.cc',
      );

  final String _key;
  final String _base;
  final int maxRetries;
  final Duration timeout;
  final Duration baseDelay;
  final HttpClient _http = HttpClient()
    ..connectionTimeout = const Duration(seconds: 10);
  final Random _random = Random();

  /// Closes idle and open connections.
  void close() => _http.close(force: true);

  /// Latest report; a [section] name (for example "revenue") narrows it.
  Future<Map<String, Object?>> report([String? section]) => _send(
      'GET',
      section == null || section.isEmpty
          ? 'sdk/report'
          : 'sdk/report?section=${Uri.encodeQueryComponent(section)}');

  /// Queues a new report build.
  Future<Map<String, Object?>> refresh() => _send('POST', 'sdk/refresh', '{}');

  /// Realtime counters.
  Future<Map<String, Object?>> live() => _send('GET', 'sdk/live');

  /// The public tool catalogue: version, groups and tools. No key is sent.
  Future<Map<String, Object?>> oracleTools() => _send('GET', _toolsPath);

  /// Runs any oracle tool (see [ToolKeys]), including ones added after this
  /// release. [save] keeps the result in the project's history; it is then sent
  /// with an Idempotency-Key (yours, or a random one) that retries reuse.
  Future<OracleResult> oracle(String tool,
      {Map<String, Object?> input = const {},
      bool save = false,
      String? idempotencyKey}) async {
    final key = save ? _idempotency(idempotencyKey) : null;
    final String payload;
    try {
      payload = jsonEncode(
          {'tool': tool, 'input': _wire(input), if (save) 'save': true});
    } on JsonUnsupportedObjectError {
      // the encoder's error holds the value, so it is not passed on
      throw ProphecyException(0, 'invalid_input', 'input cannot be encoded as JSON');
    }
    return OracleResult._(await _send('POST', 'sdk/oracle', payload, key));
  }

  /// A question in everyday words. The answer suggests the tools to use, or
  /// asks what you mean. [traditions] limits suggestions to those traditions;
  /// without it, business tools only. Do not log or store the list.
  /// Pass a question, or null and a [topic] (a key from `start.topics`).
  Future<OracleResult> ask(String? question,
          {List<String>? traditions, String? topic}) =>
      oracle(ToolKeys.startAsk, input: {
        if (question != null && question.isNotEmpty) 'question': question,
        if (topic != null && topic.isNotEmpty) 'topic': topic,
        if (traditions != null && traditions.isNotEmpty) 'traditions': traditions,
      });

  /// The decision log: `{decisions, max}`. [status]: open, due, reviewed or
  /// dropped.
  Future<Map<String, Object?>> decisions([String? status]) => _send(
      'GET',
      status == null || status.isEmpty
          ? 'sdk/decisions'
          : 'sdk/decisions?status=${Uri.encodeQueryComponent(status)}');

  /// Saves a forecast to check later: `{decision, result}`. Fields: title,
  /// metric, low, likely, high and optionally baseline, review_on (a day),
  /// probability (0-1), kill_value, note.
  Future<Map<String, Object?>> createDecision(Map<String, Object?> decision,
          {String? idempotencyKey}) async =>
      _send('POST', 'sdk/decisions', _fields(decision), _idempotency(idempotencyKey));

  /// Changes actual, status (open, dropped, reviewed), review_on or note.
  Future<Map<String, Object?>> updateDecision(
      int id, Map<String, Object?> changes) async {
    if (id < 1) throw ArgumentError('decision id must be a positive whole number');
    return _send('PATCH', 'sdk/decisions/$id', _fields(changes));
  }

  String _fields(Map<String, Object?> fields) {
    final day = fields['review_on']; // a day, not a date and time
    try {
      return jsonEncode(
          _wire({...fields, if (day is DateTime) 'review_on': OracleDate(day)}));
    } on JsonUnsupportedObjectError {
      throw ProphecyException(0, 'invalid_input', 'input cannot be encoded as JSON');
    }
  }

  String _idempotency(String? own) {
    if (own == null) {
      final r = Random.secure();
      return [for (var i = 0; i < 16; i++) r.nextInt(256).toRadixString(16).padLeft(2, '0')].join();
    }
    if (!RegExp(r'^[!-~]{1,200}$').hasMatch(own) || own.contains('\n')) {
      throw ArgumentError('idempotencyKey must be 1 to 200 printable characters without spaces');
    }
    return own;
  }

  Future<Map<String, Object?>> _send(String method, String path,
      [String? payload, String? key]) async {
    final uri = Uri.parse('$_base/api/v1/prophecy/$path');
    for (var attempt = 0;; attempt++) {
      HttpClientRequest? request;
      int status;
      String text;
      String? retryAfter;
      try {
        (status, text, retryAfter) = await () async {
          final req = request = await _http.openUrl(method, uri);
          req.followRedirects = false;
          req.headers.set(HttpHeaders.acceptHeader, 'application/json');
          req.headers.set(HttpHeaders.userAgentHeader, 'linearjeph-prophecy-dart/1.1.0');
          if (path != _toolsPath) {
            req.headers.set(HttpHeaders.authorizationHeader, 'Bearer $_key');
          }
          if (key != null) req.headers.set('Idempotency-Key', key);
          if (payload != null) {
            final bytes = utf8.encode(payload);
            req.headers.contentType = ContentType.json;
            req.contentLength = bytes.length;
            req.add(bytes);
          }
          final res = await req.close();
          return (
            res.statusCode,
            await res.transform(utf8.decoder).join(),
            res.headers.value(HttpHeaders.retryAfterHeader),
          );
        }()
            .timeout(timeout);
      } on Exception catch (e) {
        request?.abort();
        if (attempt < maxRetries) {
          await Future<void>.delayed(_delay(attempt, null));
          continue;
        }
        throw ProphecyException(0, 'transport_error', 'request failed: ${e.runtimeType}');
      }
      Object? body;
      try {
        body = jsonDecode(text);
      } on FormatException {
        body = null;
      }
      if (status >= 200 && status < 300) {
        if (body is Map<String, Object?>) return body;
        throw ProphecyException(0, 'bad_response', 'response was not a JSON object');
      }
      if ((status == 429 || status >= 500) && attempt < maxRetries) {
        await Future<void>.delayed(_delay(attempt, retryAfter));
        continue;
      }
      // A raw error body could repeat the input, so only the message is shown.
      final error = body is Map && body['error'] is Map ? body['error'] as Map : const {};
      final code = _text(error['code']);
      final message = _text(error['message']);
      throw ProphecyException(status, code.isEmpty ? 'http_$status' : code,
          message.isEmpty ? 'request failed with status $status' : message);
    }
  }

  Duration _delay(int attempt, String? retryAfter) {
    final s = int.tryParse(retryAfter?.trim() ?? '');
    if (s != null && s >= 0) return Duration(seconds: min(s, 30));
    final half = min(baseDelay.inMilliseconds << min(attempt, 6), 8000) ~/ 2;
    return Duration(milliseconds: half + _random.nextInt(half + 1));
  }
}
