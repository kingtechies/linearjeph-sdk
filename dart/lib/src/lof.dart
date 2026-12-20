import 'dart:convert';

import 'package:crypto/crypto.dart';

/// Identifier tokens (`lofh1_`), normalisation and masking.
/// See docs/lof/CONTRACT.md section 2.
const String tokenPrefix = 'lofh1_';

FormatException _bad(String kind) => FormatException('invalid $kind');

bool _isDigit(int c) => c >= 0x30 && c <= 0x39;

bool _allDigits(String s) => s.isNotEmpty && s.codeUnits.every(_isDigit);

String _digitsOnly(String s) =>
    String.fromCharCodes(s.codeUnits.where(_isDigit));

/// Returns the canonical form for [kind], or throws [FormatException].
String normalize(String kind, String value) {
  switch (kind) {
    case 'bvn':
    case 'nin':
      final d = _digitsOnly(value);
      if (d.length != 11) throw _bad(kind);
      return d;
    case 'phone':
      var d = _digitsOnly(value);
      if (d.length == 11 && d.startsWith('0')) {
        d = '234${d.substring(1)}';
      } else if (d.length == 10 && '789'.contains(d[0])) {
        d = '234$d';
      }
      if (d.length != 13 || !d.startsWith('234')) throw _bad(kind);
      return d;
    case 'email':
      return _normalizeEmail(value);
    case 'account':
      return _normalizeAccount(value);
    case 'device':
      final t = value.trim();
      if (t.isEmpty || t.length > 256) throw _bad(kind);
      return t;
    case 'ip':
      return _normalizeIp(value);
    default:
      throw ArgumentError('unknown kind: $kind');
  }
}

String _normalizeEmail(String value) {
  final s = value.trim().toLowerCase();
  final at = s.indexOf('@');
  if (at < 0 || at != s.lastIndexOf('@')) throw _bad('email');
  var local = s.substring(0, at);
  var domain = s.substring(at + 1);
  final plus = local.indexOf('+');
  if (plus >= 0) local = local.substring(0, plus);
  if (domain == 'googlemail.com') domain = 'gmail.com';
  if (domain == 'gmail.com') local = local.replaceAll('.', '');
  if (local.isEmpty ||
      !domain.contains('.') ||
      domain.startsWith('.') ||
      domain.endsWith('.')) {
    throw _bad('email');
  }
  return '$local@$domain';
}

String _normalizeAccount(String value) {
  final s = value.trim();
  var sep = -1;
  for (var i = 0; i < s.length; i++) {
    final c = s[i];
    if (c == ':' || c == '/' || c == '-') {
      if (sep >= 0) throw _bad('account');
      sep = i;
    }
  }
  if (sep < 0) throw _bad('account');
  var bank = s.substring(0, sep);
  final acct = s.substring(sep + 1);
  if (!(bank.length == 3 || bank.length == 6) || !_allDigits(bank)) {
    throw _bad('account');
  }
  if (acct.length != 10 || !_allDigits(acct)) throw _bad('account');
  if (bank.length == 3) bank = '000$bank';
  return '$bank:$acct';
}

List<int>? _parseV4(String s) {
  final p = s.split('.');
  if (p.length != 4) return null;
  final o = <int>[];
  for (final t in p) {
    if (t.isEmpty || t.length > 3 || !_allDigits(t)) return null;
    if (t.length > 1 && t.startsWith('0')) return null;
    final v = int.parse(t);
    if (v > 255) return null;
    o.add(v);
  }
  return o;
}

final RegExp _hex4 = RegExp(r'^[0-9a-fA-F]{1,4}$');

List<int>? _groups(String part, bool allowV4Last) {
  final out = <int>[];
  if (part.isEmpty) return out;
  final toks = part.split(':');
  for (var i = 0; i < toks.length; i++) {
    final t = toks[i];
    if (allowV4Last && i == toks.length - 1 && t.contains('.')) {
      final v4 = _parseV4(t);
      if (v4 == null) return null;
      out
        ..add((v4[0] << 8) | v4[1])
        ..add((v4[2] << 8) | v4[3]);
      continue;
    }
    if (!_hex4.hasMatch(t)) return null;
    out.add(int.parse(t, radix: 16));
  }
  return out;
}

String _normalizeIp(String value) {
  final s = value.trim();
  if (!s.contains(':')) {
    final o = _parseV4(s);
    if (o == null) throw _bad('ip');
    return o.join('.');
  }
  final dc = s.indexOf('::');
  if (dc != s.lastIndexOf('::')) throw _bad('ip');
  final g = List<int>.filled(8, 0);
  if (dc < 0) {
    final all = _groups(s, true);
    if (all == null || all.length != 8) throw _bad('ip');
    for (var i = 0; i < 8; i++) {
      g[i] = all[i];
    }
  } else {
    final head = _groups(s.substring(0, dc), false);
    final tail = _groups(s.substring(dc + 2), true);
    if (head == null || tail == null || head.length + tail.length > 7) {
      throw _bad('ip');
    }
    for (var i = 0; i < head.length; i++) {
      g[i] = head[i];
    }
    for (var i = 0; i < tail.length; i++) {
      g[8 - tail.length + i] = tail[i];
    }
  }
  var bestStart = -1;
  var bestLen = 0;
  var i = 0;
  while (i < 8) {
    if (g[i] != 0) {
      i++;
      continue;
    }
    var j = i;
    while (j < 8 && g[j] == 0) {
      j++;
    }
    if (j - i > bestLen) {
      bestLen = j - i;
      bestStart = i;
    }
    i = j;
  }
  if (bestLen < 2) bestStart = -1;
  final b = StringBuffer();
  var last = '';
  for (var k = 0; k < 8; k++) {
    if (k == bestStart) {
      b.write('::');
      last = ':';
      k += bestLen - 1;
      continue;
    }
    if (last.isNotEmpty && last != ':') b.write(':');
    final h = g[k].toRadixString(16);
    b.write(h);
    last = h;
  }
  return b.toString();
}

/// `"lofh1_" + hex(SHA256("lof:v1:" + kind + ":" + normalized))`.
String tokenize(String kind, String value) {
  final n = normalize(kind, value);
  final digest = sha256.convert(utf8.encode('lof:v1:$kind:$n'));
  return '$tokenPrefix$digest';
}

/// Display mask: bvn/nin `222*****678`, phone `+234803****567`,
/// email `a***@example.ng`, account `012****789`.
String mask(String kind, String value) {
  final n = normalize(kind, value);
  switch (kind) {
    case 'bvn':
    case 'nin':
      return '${n.substring(0, 3)}*****${n.substring(8)}';
    case 'phone':
      return '+${n.substring(0, 6)}****${n.substring(10)}';
    case 'email':
      return '${n[0]}***${n.substring(n.indexOf('@'))}';
    case 'account':
      final acct = n.substring(n.indexOf(':') + 1);
      return '${acct.substring(0, 3)}****${acct.substring(7)}';
    default:
      throw ArgumentError('mask is not defined for kind: $kind');
  }
}
