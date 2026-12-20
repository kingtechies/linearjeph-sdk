/// Integer kobo helpers. Never a double. Arithmetic is overflow-checked.
///
/// On the Dart VM `int` is 64-bit. When compiled to JavaScript an `int` is only
/// exact up to 2^53-1, so the bounds below shrink to that and larger values throw.
library;

final BigInt _int64Max = BigInt.parse('9223372036854775807');
final BigInt _int64Min = BigInt.parse('-9223372036854775808');
final BigInt _jsMax = BigInt.parse('9007199254740991');

// `identical(0, 0.0)` is true only when ints are JS numbers.
final bool _isJs = identical(0, 0.0);

BigInt get _hi => _isJs ? _jsMax : _int64Max;
BigInt get _lo => _isJs ? -_jsMax : _int64Min;

/// Thrown when kobo arithmetic leaves the representable range.
class MoneyOverflow implements Exception {
  const MoneyOverflow();
  @override
  String toString() => 'MoneyOverflow: kobo value out of range';
}

int _fit(BigInt v) {
  if (v > _hi || v < _lo) throw const MoneyOverflow();
  return v.toInt();
}

final RegExp _amount = RegExp(r'^-?(0|[1-9][0-9]{0,15})(\.[0-9]{1,2})?$');

/// Parses `-?(0|[1-9]\d{0,15})(\.\d{1,2})?` to kobo. Rejects floats,
/// exponents and commas with a [FormatException].
int parse(String text) {
  if (!_amount.hasMatch(text)) throw const FormatException('invalid amount');
  final neg = text.startsWith('-');
  final body = neg ? text.substring(1) : text;
  final dot = body.indexOf('.');
  final whole = BigInt.parse(dot < 0 ? body : body.substring(0, dot));
  var frac = BigInt.zero;
  if (dot >= 0) {
    final f = body.substring(dot + 1);
    frac = BigInt.parse(f.length == 1 ? '${f}0' : f);
  }
  final kobo = whole * BigInt.from(100) + frac;
  return _fit(neg ? -kobo : kobo);
}

/// Formats kobo as `"12.30"`.
String format(int kobo) {
  final b = BigInt.from(kobo);
  final abs = b.abs();
  final q = abs ~/ BigInt.from(100);
  final r = (abs % BigInt.from(100)).toInt();
  return '${b.isNegative ? '-' : ''}$q.${r < 10 ? '0' : ''}$r';
}

int add(int a, int b) => _fit(BigInt.from(a) + BigInt.from(b));

int sub(int a, int b) => _fit(BigInt.from(a) - BigInt.from(b));

int mul(int a, int k) => _fit(BigInt.from(a) * BigInt.from(k));

/// Largest-remainder split; ties go to the lower index. Parts sum to [total].
List<int> allocate(int total, List<int> ratios) {
  if (total < 0) throw ArgumentError('total must be >= 0');
  if (ratios.isEmpty || ratios.any((r) => r < 0)) {
    throw ArgumentError('ratios must be non-empty and >= 0');
  }
  final sum = ratios.fold<BigInt>(BigInt.zero, (a, r) => a + BigInt.from(r));
  if (sum == BigInt.zero) throw ArgumentError('ratios must not all be zero');
  final t = BigInt.from(total);
  final parts = <BigInt>[];
  final rems = <BigInt>[];
  for (final r in ratios) {
    final p = t * BigInt.from(r);
    parts.add(p ~/ sum);
    rems.add(p % sum);
  }
  var left = t - parts.fold<BigInt>(BigInt.zero, (a, p) => a + p);
  while (left > BigInt.zero) {
    var best = 0;
    for (var i = 1; i < rems.length; i++) {
      if (rems[i] > rems[best]) best = i;
    }
    parts[best] += BigInt.one;
    rems[best] = BigInt.from(-1);
    left -= BigInt.one;
  }
  return [for (final p in parts) p.toInt()];
}

/// Fee in basis points, half-up: `(amount*bps+5000) // 10000`.
int feeBps(int amountKobo, int bps) {
  if (amountKobo < 0 || bps < 0) {
    throw ArgumentError('amount and bps must be >= 0');
  }
  final n = BigInt.from(amountKobo) * BigInt.from(bps) + BigInt.from(5000);
  _fit(n);
  return (n ~/ BigInt.from(10000)).toInt();
}
