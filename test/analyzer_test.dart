import 'package:flutter_test/flutter_test.dart';
import 'package:vyrex/analyzer.dart';

void main() {
  test('non-APK input is inconclusive, not clean', () async {
    final r = await analyze('pubspec.yaml');
    expect(r.error, isNotNull);
    expect(r.cls, startsWith('غير حاسم'));
  });
}
