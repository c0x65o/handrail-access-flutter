import 'dart:convert';
import 'dart:io';
import 'package:cryptography/cryptography.dart' show Sha256;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:handrail_access/handrail_access.dart';
import 'package:handrail_access/src/vault.dart' show canonicalJson;
import 'vault_test.dart' show SoftPhone, integer;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final path = Platform.environment['ACCESS_TEST_OWNER'];
  final vector = jsonDecode(File(path ?? 'test/owner.json').readAsStringSync());
  final local = vector['local'],
      s = vector['sealed'],
      ticket = vector['ticket'];
  final mock = SoftPhone();
  BigInt secret(String k) =>
      integer(base64Url.decode(base64Url.normalize(vector[k])));
  mock.seed('phone', secret('phoneSign'), secret('phoneWrap'));
  final target = SoftPhone()
    ..seed('target', secret('targetFixtureScalar'), BigInt.one);
  Future<String> Function(String) fresh(dynamic pin) => (nonce) async {
        String encode(List<int> bytes) =>
            base64Url.encode(bytes).replaceAll('=', '');
        final h = encode(
            (await Sha256().hash(utf8.encode(canonicalJson(pin)))).bytes);
        final input = Uint8List.fromList(utf8.encode(canonicalJson([
          'access.owner.3',
          'current',
          [h, nonce]
        ])));
        return encode(await target.call(MethodCall('sign', {
          'alias': 'target',
          'reason': 'fixture',
          'input': input
        })) as Uint8List);
      };
  final reviews = <String>[], calls = <String>[];
  final phone = OwnerPhone('phone', (text) async {
    reviews.add(text);
    return true;
  });
  setUp(() {
    calls.clear();
    reviews.clear();
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(const MethodChannel('handrail_access'),
            (call) async {
      expect(call.method, startsWith('owner3.'));
      final method = call.method.substring('owner3.'.length);
      calls.add(method);
      return mock.call(MethodCall(method, call.arguments));
    });
  });
  test(
      'physical setup hash, possession, committed replacement and independent updates',
      () async {
    expect(
        await OwnerPhone.provision(
            vector['pinHash'], local, s, vector['proofs']),
        local);
    await expectLater(
        OwnerPhone.provision(
            vector['sessionProof'], local, s, vector['proofs']),
        throwsA(anything));
    final change = vector['change'], next = change['rotation']['next'];
    expect(await OwnerPhone.advance(local, change), next);
    await expectLater(OwnerPhone.advance(next, change), throwsA(anything));
    await expectLater(
        OwnerPhone.advance(local, {...change, 'ack': vector['sessionProof']}),
        throwsA(anything));
    final bytes = Uint8List.fromList(utf8.encode('fixture'));
    expect(
        await OwnerPhone.verifyUpdate(
            local, 'phone', 1, bytes, vector['release']),
        2);
    await expectLater(
        OwnerPhone.verifyUpdate(local, 'phone', 2, bytes, vector['release']),
        throwsA(anything));
  });
  test('Node canonical intent and sealed value open on the phone', () async {
    expect(canonicalJson([ticket['request']]), vector['review']);
    expect(await OwnerPhone.pin(local['policy'], s), local);
    expect(
        await phone.open(local, s, fresh(local)), utf8.encode('fixture-only'));
    expect(calls, ['enroll', 'agree']);
  });
  test('strict phone roundtrip and possession', () async {
    final sealed = await OwnerPhone.sealLocal(
        local['policy'], Uint8List.fromList(utf8.encode('dart-only')));
    final pin = await OwnerPhone.pin(local['policy'], sealed);
    expect(await phone.open(pin, sealed, fresh(pin)), utf8.encode('dart-only'));
    final proof = await phone.pair(local);
    expect(proof['id'], local['policy']['factors'][2]['id']);
    if (path != null)
      File('$path.dart').writeAsStringSync(
          jsonEncode({'sealed': sealed, 'pin': pin, 'proof': proof}));
  });
  test(
      'bad target, extra wrap, duplicated factor, stale or changed scope fail before biometrics',
      () async {
    final bad = jsonDecode(jsonEncode(local));
    bad['policy']['factors'][1] = bad['policy']['factors'][0];
    await expectLater(phone.open(bad, s, fresh(local)), throwsA(anything));
    await expectLater(
        phone.open(
            local,
            {
              ...s,
              'wraps': [...s['wraps'], s['wraps'][0]]
            },
            fresh(local)),
        throwsA(anything));
    await expectLater(
        phone.open(local, s, fresh(vector['change']['rotation']['next'])),
        throwsA(anything));
    for (final key in [
      'signature',
      'requester',
      'target',
      'expires',
      'seconds',
      'payloadHash',
      'sessionKey'
    ]) {
      final r = jsonDecode(jsonEncode(ticket)), q = r['request'];
      if (key == 'signature') {
        r[key] = vector['sessionProof'];
      } else if (key == 'target') {
        q['scope'][key] = 'other';
      } else if (key == 'expires') {
        q[key] = 1;
      } else {
        q['intent'][key] = key == 'seconds' ? 12 : 'changed';
      }
      await expectLater(phone.approve(local, r), throwsA(anything));
    }
    expect(calls.where((e) => e != 'enroll'), isEmpty);
    expect(reviews, isEmpty);
  });
  if (path != null)
    test('live challenge signs exact bytes after review without ECDH',
        () async {
      final approval = await phone.approve(local, ticket);
      expect(reviews, [vector['review']]);
      expect(calls, ['enroll', 'sign']);
      File('$path.approval').writeAsStringSync(jsonEncode(approval));
    });
}
