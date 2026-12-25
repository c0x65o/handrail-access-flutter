import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:handrail_access/handrail_access.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('handrail_access');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  test('supported probes without an alias or key creation', () async {
    for (final available in [true, false]) {
      messenger.setMockMethodCallHandler(channel, (call) async {
        expect(call.method, 'supported');
        expect(call.arguments, isNull);
        return available;
      });
      expect(await HandrailAccess.supported(), available);
    }
  });

  test('pre-31 Android fails closed across v1, v2 and owner3', () async {
    final calls = <String>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call.method);
      throw PlatformException(code: 'unsupported_android');
    });
    expect(await HandrailAccess.supported(), isFalse);
    final unsupported = throwsA(isA<AccessException>()
        .having((e) => e.code, 'code', 'unsupported_android'));
    const legacy = HandrailAccess('test/project', 'phone');
    await expectLater(legacy.enroll(), unsupported);
    await expectLater(legacy.approveEnrollment('A' * 43), unsupported);
    await expectLater(
        const AccessVault('phone', label: 'Test').device(), unsupported);
    await expectLater(
        OwnerPhone('phone', (_) async => fail('no prompt')).enroll(),
        unsupported);
    expect(calls, ['supported', 'enroll', 'sign', 'enroll', 'owner3.enroll']);
  });

  test('other platform failures retain their original error', () async {
    messenger.setMockMethodCallHandler(channel, (_) async {
      throw PlatformException(code: 'denied');
    });
    final denied = throwsA(
        isA<PlatformException>().having((e) => e.code, 'code', 'denied'));
    await expectLater(HandrailAccess.supported(), denied);
    await expectLater(
        const HandrailAccess('test/project', 'phone').enroll(), denied);
  });

  test('platform enrollment and approval pass exact bytes and alias', () async {
    const sdk = HandrailAccess('test/project', 'phone');
    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.arguments['alias'], 'phone');
      if (call.method == 'enroll')
        return {'publicKey': Uint8List(91), 'agreement': Uint8List(65)};
      expect(call.method, 'sign');
      expect(call.arguments['input'], Uint8List(32));
      return Uint8List.fromList([1, 2, 3]);
    });
    expect((await sdk.enroll())['id']!.length, 43);
    expect(await sdk.approveEnrollment('A' * 43), 'AQID');
    await expectLater(sdk.approveEnrollment('AA'), throwsFormatException);
  });
}
