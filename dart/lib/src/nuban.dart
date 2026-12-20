/// NUBAN check digit: weights `3,7,3,3,7,3,3,7,3,3,7,3,3,7,3` over
/// `bank(6) + serial(9)`; `check = (10 - sum % 10) % 10`.
library;

const List<int> _weights = [3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3];

bool _digits(String s, List<int> lengths) =>
    lengths.contains(s.length) &&
    s.codeUnits.every((c) => c >= 0x30 && c <= 0x39);

String? _padBank(String bank) {
  if (!_digits(bank, const [3, 6])) return null;
  return bank.length == 3 ? '000$bank' : bank;
}

/// Check digit for a 9-digit serial under [bankCode] (3 or 6 digits).
int checkDigit(String bankCode, String serial9) {
  final bank = _padBank(bankCode);
  if (bank == null) throw ArgumentError('bank code must be 3 or 6 digits');
  if (!_digits(serial9, const [9])) {
    throw ArgumentError('serial must be 9 digits');
  }
  final s = bank + serial9;
  var sum = 0;
  for (var i = 0; i < 15; i++) {
    sum += (s.codeUnitAt(i) - 0x30) * _weights[i];
  }
  return (10 - sum % 10) % 10;
}

/// True when the 10-digit [account] carries the right check digit for the bank.
bool valid(String bankCode, String account) {
  if (_padBank(bankCode) == null || !_digits(account, const [10])) {
    return false;
  }
  return checkDigit(bankCode, account.substring(0, 9)) ==
      account.codeUnitAt(9) - 0x30;
}
