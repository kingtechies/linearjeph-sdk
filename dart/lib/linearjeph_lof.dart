/// LOF (Layers of Fintech) client/mobile SDK.
///
/// Tokens, masks, integer-kobo money, NUBAN and device signals only. There is
/// deliberately no API key and no HTTP client: `ljk_` keys never go in mobile
/// apps. Your app sends tokens and signals to your own backend, which uses a
/// server-side LOF SDK.
///
/// ```dart
/// import 'package:linearjeph_lof/linearjeph_lof.dart';
/// ```
library;

export 'src/device_signals.dart';
export 'src/lof.dart' show mask, normalize, tokenPrefix, tokenize;

// Namespaced helpers so names like `parse` and `valid` stay readable:
// `money.parse('12.30')`, `nuban.valid('058', '0123456785')`.
import 'src/money.dart' as money_impl;
import 'src/nuban.dart' as nuban_impl;

export 'src/money.dart' show MoneyOverflow;

/// Money helpers on integer kobo.
const money = _Money();

/// NUBAN helpers.
const nuban = _Nuban();

class _Money {
  const _Money();

  /// Parses `"12.30"` to `1230`. Throws [FormatException] on bad input.
  int parse(String text) => money_impl.parse(text);

  /// Formats kobo as `"12.30"`.
  String format(int kobo) => money_impl.format(kobo);

  /// Checked add; throws [MoneyOverflow].
  int add(int a, int b) => money_impl.add(a, b);

  /// Checked subtract; throws [MoneyOverflow].
  int sub(int a, int b) => money_impl.sub(a, b);

  /// Checked multiply; throws [MoneyOverflow].
  int mul(int a, int k) => money_impl.mul(a, k);

  /// Largest-remainder split, ties to the lower index.
  List<int> allocate(int total, List<int> ratios) =>
      money_impl.allocate(total, ratios);

  /// Half-up basis-point fee.
  int feeBps(int amountKobo, int bps) => money_impl.feeBps(amountKobo, bps);
}

class _Nuban {
  const _Nuban();

  bool valid(String bankCode, String account) =>
      nuban_impl.valid(bankCode, account);

  int checkDigit(String bankCode, String serial9) =>
      nuban_impl.checkDigit(bankCode, serial9);
}
