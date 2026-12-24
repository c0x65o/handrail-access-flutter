import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:handrail_access/handrail_access.dart';
import 'package:handrail_access/src/vault.dart' show canonicalJson;
import 'package:pointycastle/export.dart';

final curve = ECCurve_secp256r1();
BigInt integer(List<int> b) =>
    b.fold(BigInt.zero, (n, x) => (n << 8) | BigInt.from(x));
Uint8List bytes32(BigInt n) => Uint8List.fromList(List.generate(
    32, (i) => ((n >> (8 * (31 - i))) & BigInt.from(255)).toInt()));

/// Software stand-in for the Secure Enclave plugin, one key pair per alias.
class SoftPhone {
  void seed(String alias, BigInt signing, BigInt agreement) {
    _keys["$alias.s"] = signing;
    _keys["$alias.a"] = agreement;
  }

  final prompts = <String>[];
  final _keys = <String, BigInt>{};
  BigInt _key(String name) => _keys.putIfAbsent(
      name,
      () =>
          integer(List.generate(32, (_) => Random.secure().nextInt(256))) %
              (curve.n - BigInt.one) +
          BigInt.one);
  Uint8List _public(String name) => (curve.G * _key(name))!.getEncoded(false);

  Future<Object?> call(MethodCall call) async {
    final alias = call.arguments['alias'] as String;
    if (call.method == 'enroll') {
      const prefix = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
        0x02, //
        0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
        0x42, 0x00,
      ];
      return {
        'publicKey': Uint8List.fromList([...prefix, ..._public('$alias.s')]),
        'agreement': _public('$alias.a'),
      };
    }
    prompts.add(call.arguments['reason'] as String);
    final input = call.arguments['input'] as Uint8List;
    if (call.method == 'agree') {
      final p = curve.curve.decodePoint(input)! * _key('$alias.a');
      return bytes32(p!.x!.toBigInteger()!);
    }
    final signer = ECDSASigner(SHA256Digest(), HMac(SHA256Digest(), 64))
      ..init(true, PrivateKeyParameter(ECPrivateKey(_key('$alias.s'), curve)));
    final s = signer.generateSignature(input) as ECSignature;
    List<int> der(BigInt n) {
      var b = bytes32(n).skipWhile((x) => x == 0).toList();
      if (b[0] > 127) b = [0, ...b];
      return [2, b.length, ...b];
    }

    final body = [...der(s.r), ...der(s.s)];
    return Uint8List.fromList([0x30, body.length, ...body]);
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  HttpOverrides.global = null;
  final phone = SoftPhone();
  TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
      .setMockMethodCallHandler(
          const MethodChannel('handrail_access'), phone.call);
  Matcher denied(String code) =>
      throwsA(isA<AccessException>().having((e) => e.code, 'code', code));

  test('canonical JSON matches the server', () {
    expect(
        canonicalJson({
          'b': 1,
          'a': ['é\n', null, true]
        }),
        '{"a":["é\\n",null,true],"b":1}');
    expect(() => canonicalJson(1.5), throwsFormatException);
  });
  test('ceremonies expose what a person must review', () async {
    final c = AccessCeremony.parse(jsonEncode({
      'ticket': 'A' * 43,
      'operation': 'grant',
      'expiresAt': '2027-01-01T00:00:00.000Z',
      'rpId': 'access.example',
      'vault': {'id': 'v', 'status': 'active', 'devices': [], 'candidates': []},
      'grant': {
        'id': 'g', 'item': 'fw', 'version': 2, //
        'audience': 'ssh', 'reason': 'Rotate', 'seconds': 60,
      },
    }));
    expect(c.grant!.reason, 'Rotate');
    const vault = AccessVault('p', label: 'Phone');
    await expectLater(() => vault.join(c), denied('operation_mismatch'));
    final insecure =
        AccessVault('p', label: 'Phone', url: Uri.parse('http://a.example'));
    await expectLater(() => insecure.refresh(c), denied('insecure_url'));
  });

  // Started by test/flutter.mjs with a real broker and a stand-in app backend.
  final backend = Platform.environment['ACCESS_TEST_BACKEND'];
  test('phone onboards, seals, grants and manages devices', () async {
    Future<dynamic> ask(String call, [Map<String, dynamic>? args]) async {
      final client = HttpClient();
      final request = await client.postUrl(Uri.parse(backend!));
      request.write(jsonEncode({'call': call, ...?args}));
      final response = await request.close();
      final text = await utf8.decoder.bind(response).join();
      client.close();
      expect(response.statusCode, 200, reason: text);
      return jsonDecode(text);
    }

    Future<AccessCeremony> begin(String op, [Map<String, dynamic>? a]) async =>
        AccessCeremony(await ask('begin', {'operation': op, ...?a}));
    final setup = await ask('setup');
    final url = Uri.parse(setup['url'] as String);
    final vault = AccessVault('one',
        label: "Owner's phone ✓",
        url: url,
        masterId: setup['master'] as String);
    final wrong = AccessVault('one', label: 'x', url: url, masterId: 'x');

    // A security key joined first from a browser. The phone creates the vault.
    final onboarding = await begin('onboard');
    await expectLater(
        () => wrong.onboard(onboarding), denied('master_mismatch'));
    final created = await vault.onboard(onboarding,
        confirmDevice: (d, code) => code == setup['keyCode']);
    expect(created.vaultStatus, 'active');
    expect(created.devices.length, 2);
    expect((await ask('verify', {'receipt': created.receipt}))['operation'],
        'onboard');

    await vault.seal(
        await begin('put'),
        ItemInput('from-phone', utf8.encode('phone-secret'),
            sensitivity: Sensitivity.critical, label: 'Zoë'));
    await vault.migrate(await begin('migrate'), [
      for (var i = 0; i < 3; i++)
        ItemInput('m$i', utf8.encode('value-$i'),
            sensitivity: Sensitivity.protected)
    ]);
    await vault.seal(
        await begin('update', {'item': 'm1'}),
        ItemInput('m1', utf8.encode('value-1b'),
            sensitivity: Sensitivity.protected, version: 2));
    expect(utf8.decode((await vault.unseal(await begin('get'), 'm1')).value),
        'value-1b');
    expect(
        utf8.decode(
            (await vault.unseal(await begin('get'), 'm1', version: 1)).value),
        'value-1');

    // The browser SDK and phone read each other's items.
    expect((await ask('browserRead', {'item': 'from-phone'}))['value'],
        'phone-secret');
    await ask('browserSeal', {'item': 'from-browser', 'value': 'web-secret'});
    expect(
        utf8.decode(
            (await vault.unseal(await begin('get'), 'from-browser')).value),
        'web-secret');

    phone.prompts.clear();
    final request = AccessCeremony(await ask('grant', {'item': 'from-phone'}));
    expect(request.grant!.audience, 'ssh');
    final grant = await vault.approveGrant(request);
    expect(phone.prompts.last, 'Allow ssh to read from-phone for 60s');
    expect(
        (await ask('redeem', {'token': grant.token}))['value'], 'phone-secret');

    // Replace this phone from itself, then check the old one is locked out.
    final next = AccessVault('two', label: 'New phone', url: url);
    final nextDevice = await next.device();
    await expectLater(
        () async =>
            next.join(await begin('join', {'deviceKind': 'mobile_ecdh'})),
        denied('existing_device_not_confirmed'));
    final ticket = await begin('join', {'deviceKind': 'mobile_ecdh'});
    final forged =
        jsonDecode(jsonEncode(await ask('raw'))) as Map<String, dynamic>;
    forged['vault']['id'] = '00000000-0000-4000-8000-000000000000';
    await expectLater(
        () => next.join(AccessCeremony(forged)), denied('ceremony_mismatch'));
    final joined = await next.join(ticket, confirmExisting: (_, __) => true);
    expect(joined.pairingCode,
        matches(RegExp(r'^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$')));
    await expectLater(
        () async => vault.replaceDevice(
            await begin('replace'), 'x', nextDevice.id, (_, __) => false),
        denied('device_not_confirmed'));
    await vault.replaceDevice(await begin('replace'), (await vault.device()).id,
        nextDevice.id, (d, code) => code == joined.pairingCode);
    await expectLater(() async => vault.unseal(await begin('get'), 'm0'),
        denied('device_not_active'));
    expect(utf8.decode((await next.unseal(await begin('get'), 'm0')).value),
        'value-0');

    final third = AccessVault('three', label: 'Tablet', url: url);
    await third.join(await begin('join', {'deviceKind': 'mobile_ecdh'}),
        confirmExisting: (_, __) => true);
    final thirdId = (await third.device()).id;
    await next.enrollDevice(await begin('enroll'), thirdId, (_, __) => true);
    await third.unseal(await begin('get'), 'm0');
    await next.revokeDevice(await begin('revoke'), thirdId);
    await expectLater(() async => third.unseal(await begin('get'), 'm0'),
        denied('device_not_active'));

    final kit = await next.exportRecoveryKit(await begin('export'));
    expect(kit, isNot(contains('phone-secret')));
    expect((await ask('openKit', {'kit': kit}))['value'], 'phone-secret');
  }, skip: backend == null ? 'run by test/integration.mjs' : false);
}
