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
  if (path != null) {
    HttpOverrides.global = null;
  }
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
  test('vault setup, entry edits, rekey and stale proof rejection', () async {
    final p = local['policy'], fs = p['factors'];
    final vault = await OwnerVault.setup(p['scope'], [fs.first, fs.last]);
    expect(vault.ids, isEmpty);
    final paired = await phone.pair(vault.head);
    expect(paired['id'], fs.last['id']);
    await expectLater(
        OwnerVault.setup(p['scope'], [fs[0], fs[1]]), throwsA(anything));
    final create =
        await vault.edit('create', 'asset1', value: Uint8List.fromList([42]));
    final saved = await OwnerVault.load(create.next.head, create.next.sealed);
    final box = create.upload['items'].single;
    final h = await OwnerPhone.pin({
      ...saved.head['policy'],
      'operations': ['vault.entry', 'id.asset1']
    }, box);
    expect(await saved.open(phone, 'asset1', box, fresh(h)), [42]);
    await expectLater(
        saved.open(phone, 'asset1', box, fresh(vault.head)), throwsA(anything));
    await expectLater(
        saved.edit('create', 'asset1', value: Uint8List(1)), throwsA(anything));
    final updated =
        await saved.edit('update', 'asset1', value: Uint8List.fromList([43]));
    expect(updated.next.ids, ['asset1']);
    final rotated =
        await saved.rekey(fs, (id) => saved.open(phone, id, box, fresh(h)));
    expect(rotated.next.ids, ['asset1']);
    expect(rotated.upload['items'].single['wraps'].length, 3);
    expect((await saved.edit('remove', 'asset1')).next.ids, isEmpty);
    if (path != null) {
      final fromNode = jsonDecode(File('$path.vault').readAsStringSync());
      final first = await OwnerVault.load(fromNode['head'], fromNode['sealed']);
      final proof = await phone.pair(first.head);
      final second = await OwnerVault.load(
          fromNode['draft']['head'], fromNode['draft']['sealed']);
      expect(
          await second.open(phone, 'node', fromNode['draft']['items'].single,
              fresh(fromNode['entry'])),
          [19]);
      final draft =
          await first.edit('create', 'dart', value: Uint8List.fromList([27]));
      final client = HttpClient();
      addTearDown(() => client.close(force: true));
      Future<Map<String, dynamic>> send(
          String call, Map<String, dynamic> body) async {
        final req = await client
            .postUrl(Uri.parse(Platform.environment['ACCESS_TEST_BACKEND']!));
        req.write(jsonEncode({'call': call, ...body}));
        final res = await req.close();
        final text = await utf8.decoder.bind(res).join();
        expect(res.statusCode, 200, reason: text);
        return jsonDecode(text);
      }

      final begin =
          await send('strictBegin', {'proof': proof, 'draft': draft.upload});
      await OwnerPhone.provision(
          fromNode['fingerprint'], first.head, first.sealed, begin['proofs']);
      final approval = await draft.approve(phone, begin['ticket']);
      final commit = await send('strictCommit', {'approval': approval});
      final committed = await draft.committed(commit['change']);
      expect(
          await committed.open(
              phone,
              'dart',
              commit['box'],
              (nonce) async =>
                  (await send('strictFresh', {'nonce': nonce}))['signature']
                      as String),
          [27]);
      File('$path.return').writeAsStringSync(
          jsonEncode({'proof': proof, 'draft': draft.upload}));
    }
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
