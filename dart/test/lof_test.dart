import 'dart:convert';
import 'dart:io';

import 'package:linearjeph_lof/linearjeph_lof.dart';
import 'package:test/test.dart';

Map<String, dynamic> _vectors() =>
    jsonDecode(File('test/vectors.json').readAsStringSync())
        as Map<String, dynamic>;

List<Map<String, dynamic>> _list(String k) =>
    (_vectors()[k] as List<dynamic>).cast<Map<String, dynamic>>();

void main() {
  test('vectors version', () {
    expect(_vectors()['version'], 'lof-vectors/1');
  });

  group('tokenize', () {
    for (final c in _list('tokenize')) {
      test('${c['kind']} ${c['value']}', () {
        expect(normalize(c['kind'] as String, c['value'] as String),
            c['normalized']);
        expect(tokenize(c['kind'] as String, c['value'] as String), c['token']);
      });
    }
    for (final c in _list('tokenize_invalid')) {
      test('invalid ${c['kind']} "${c['value']}"', () {
        expect(() => tokenize(c['kind'] as String, c['value'] as String),
            throwsFormatException);
      });
    }
    test('ip canonical forms', () {
      expect(normalize('ip', '2001:0db8:0000:0000:0000:0000:0000:0001'),
          '2001:db8::1');
      expect(normalize('ip', '::1'), '::1');
      expect(normalize('ip', '0:0:0:0:0:0:0:0'), '::');
      expect(normalize('ip', '1:0:2:3:4:5:6:7'), '1:0:2:3:4:5:6:7');
      expect(normalize('ip', '1:0:0:2:0:0:3:0'), '1::2:0:0:3:0');
      expect(normalize('ip', '::ffff:1.2.3.4'), '::ffff:102:304');
      for (final bad in [
        '01.2.3.4',
        '1::2::3',
        ':::',
        '1:2:3:4:5:6:7:8:9',
        'fe80::1%eth0',
        '',
      ]) {
        expect(() => normalize('ip', bad), throwsFormatException, reason: bad);
      }
    });
    test('identifier edges', () {
      expect(normalize('email', 'A.B+x@Gmail.com'), 'ab@gmail.com');
      expect(normalize('email', 'a.b+t@example.ng'), 'a.b@example.ng');
      for (final bad in ['a@b@c.com', '+x@c.com', 'a@localhost', '@c.com']) {
        expect(() => normalize('email', bad), throwsFormatException,
            reason: bad);
      }
      expect(normalize('phone', '9031234567'), '2349031234567');
      expect(() => normalize('phone', '6031234567'), throwsFormatException);
      expect(normalize('account', '058-0123456789'), '000058:0123456789');
      expect(
          () => normalize('account', '058:012:3456789'), throwsFormatException);
      expect(() => normalize('device', 'x' * 257), throwsFormatException);
      expect(normalize('device', 'x' * 256).length, 256);
      expect(() => tokenize('dob', '1990'), throwsArgumentError);
      expect(() => mask('ip', '1.2.3.4'), throwsArgumentError);
    });
  });

  group('mask', () {
    for (final c in _list('mask')) {
      test('${c['kind']}', () {
        expect(mask(c['kind'] as String, c['value'] as String), c['masked']);
      });
    }
  });

  group('money', () {
    for (final c in _list('money_parse')) {
      test('parse ${c['input']}', () {
        expect(money.parse(c['input'] as String), c['kobo']);
      });
    }
    for (final s in (_vectors()['money_parse_invalid'] as List<dynamic>)) {
      test('invalid "$s"', () {
        expect(() => money.parse(s as String), throwsFormatException);
      });
    }
    for (final c in _list('money_format')) {
      test('format ${c['kobo']}', () {
        expect(money.format(c['kobo'] as int), c['text']);
      });
    }
    for (final c in _list('allocate')) {
      test('allocate ${c['total']} ${c['ratios']}', () {
        expect(
            money.allocate(
                c['total'] as int, (c['ratios'] as List<dynamic>).cast<int>()),
            c['parts']);
      });
    }
    for (final c in _list('fee_bps')) {
      test('fee ${c['amount_kobo']}@${c['bps']}', () {
        expect(money.feeBps(c['amount_kobo'] as int, c['bps'] as int),
            c['fee_kobo']);
      });
    }
    test('overflow and edges', () {
      final max = money.parse('9999999999999999.99');
      expect(() => money.add(9223372036854775807, 1),
          throwsA(isA<MoneyOverflow>()));
      expect(() => money.sub(-9223372036854775807 - 1, 1),
          throwsA(isA<MoneyOverflow>()));
      expect(() => money.mul(max, 100), throwsA(isA<MoneyOverflow>()));
      expect(() => money.feeBps(9223372036854775807, 10000),
          throwsA(isA<MoneyOverflow>()));
      expect(money.add(2, 3), 5);
      expect(money.format(-9223372036854775807 - 1), '-92233720368547758.08');
      expect(money.parse('-0'), 0);
      expect(money.parse('-0.05'), -5);
      for (final bad in ['12345678901234567', '+1', '١', '-', '.5']) {
        expect(() => money.parse(bad), throwsFormatException, reason: bad);
      }
      expect(money.allocate(10, [1, 0, 1]), [5, 0, 5]);
      final big = money.allocate(9223372036854775807, [1, 1, 1]);
      expect(big.reduce((a, b) => a + b), 9223372036854775807);
      expect(() => money.allocate(5, [0, 0]), throwsArgumentError);
      expect(() => money.allocate(-5, [1]), throwsArgumentError);
      expect(() => money.allocate(5, []), throwsArgumentError);
    });
  });

  group('nuban', () {
    for (final c in _list('nuban')) {
      test('${c['bank_code']} ${c['account']}', () {
        expect(nuban.valid(c['bank_code'] as String, c['account'] as String),
            c['valid']);
      });
    }
    test('edges', () {
      expect(nuban.checkDigit('058', '012345678'), 5);
      expect(() => nuban.checkDigit('058', '12'), throwsArgumentError);
      expect(nuban.valid('058', '01234567a5'), isFalse);
      expect(nuban.valid('058', '012345678'), isFalse);
    });
  });

  group('DeviceSignals', () {
    test('defaults', () {
      expect(const DeviceSignals().toJson(), {
        'token': null,
        'new': false,
        'rooted': false,
        'emulator': false,
        'sim_changed_hours': null,
        'app_attested': null,
      });
    });
    test('full', () {
      final j = const DeviceSignals(
        rooted: true,
        emulator: true,
        simChangedHours: 3,
        appAttested: false,
        newDevice: true,
        deviceId: 'a1b2c3-device',
      ).toJson();
      expect(j['token'],
          'lofh1_b201480ddf856e18efcb5feaabb627380effd54cd266b8644d2c933989627fe7');
      expect(j['rooted'], true);
      expect(j['emulator'], true);
      expect(j['sim_changed_hours'], 3);
      expect(j['app_attested'], false);
      expect(j['new'], true);
      expect(jsonDecode(jsonEncode(j)), j);
    });
    test('raw device id never appears in output', () {
      final s =
          jsonEncode(const DeviceSignals(deviceId: 'raw-id-123').toJson());
      expect(s.contains('raw-id-123'), isFalse);
    });
    test('equality', () {
      expect(
          const DeviceSignals(rooted: true), const DeviceSignals(rooted: true));
      expect(const DeviceSignals(rooted: true).hashCode,
          const DeviceSignals(rooted: true).hashCode);
      expect(const DeviceSignals() == const DeviceSignals(newDevice: true),
          isFalse);
    });
  });
}
