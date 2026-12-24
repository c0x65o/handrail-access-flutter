import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:handrail_access/handrail_access.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  test('platform enrollment and approval pass exact bytes and alias', () async {
    const sdk = HandrailAccess('test/project', 'phone');
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(const MethodChannel('handrail_access'),
            (call) async {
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
