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
  // Dual profile integration vectors.
  test('explicit offline profile rejects legacy pins and password-only setup',
      () async {
    await expectLater(OfflineRecovery.anchor(local), throwsA(anything));
    final p = local['policy'];
    await expectLater(
        OfflineRecovery.enroll(
            p['scope'],
            p['factors'][2],
            OfflineRecovery.generatePassword(),
            (_) => throw StateError('phone'),
            (_) async => true),
        throwsA(anything));
    await expectLater(
        OfflineRecovery.enroll(p['scope'], p['factors'][0], 'short',
            (_) => throw StateError('missing'), (_) async => true),
        throwsA(anything));
  });
  if (path != null)
    test(
        'dual Node USB write -> offline Dart read, phone edit/read -> worker export',
        () async {
      const password = 'fixture-only-password';
      final data = jsonDecode(File('$path.dual').readAsStringSync());
      final s = data['current'], file = data['file'];
      final vault = await OwnerVault.load(s['head'], s['sealed']);
      final checkpoint = await OfflineRecovery.anchor(vault.head);
      expect(
          (await OwnerVault.loadDual(s['head'], s['sealed'], checkpoint)).ids,
          ['node']);
      await expectLater(
          OwnerVault.loadDual(
              s['head'], s['sealed'], {...checkpoint, 'revision': 1}),
          throwsA(anything));
      mock.seed(
          'usb',
          integer(base64Url.decode(base64Url.normalize(data['signing']))),
          BigInt.one);
      String b64(List<int> b) => base64Url.encode(b).replaceAll('=', '');
      Future<List<int>> sha(List<int> b) async =>
          (await Sha256().hash(b)).bytes;
      Future<Map<String, dynamic>> usb(Map<String, dynamic> req) async {
        const rp = 'owner.access.invalid';
        if (req['action'] == 'create')
          return {
            'id': file['recipient']['id'],
            'sign': file['recipient']['sign']
          };
        final derive = ['offline', 'derive'].contains(req['action']);
        final auth = [
          ...await sha(utf8.encode(rp)),
          derive ? 133 : 5,
          0,
          0,
          0,
          0,
          if (derive) ...[0xa1, 0x6b, ...utf8.encode('hmac-secret'), 0x41, 1]
        ];
        final client = utf8.encode(jsonEncode({
          'type': 'webauthn.get',
          'challenge': req['challenge'],
          'origin': 'https://$rp',
          'crossOrigin': false
        }));
        final sig = await mock.call(MethodCall('sign', {
          'alias': 'usb',
          'reason': 'test',
          'input': Uint8List.fromList([...auth, ...await sha(client)])
        })) as Uint8List;
        return {
          'id': req['id'],
          'kind': 'fido',
          'signature': b64(sig),
          'client': b64(client),
          'auth': b64(auth),
          if (derive)
            'secret': data[req['action'] == 'offline' ? 'secret' : 'online']
        };
      }

      Future<bool> yes(String _) async => true;
      expect(
          await OfflineRecovery.read(
              file, checkpoint, 'node', password, usb, yes),
          [19]);
      await expectLater(
          OfflineRecovery.read(
              file, checkpoint, 'node', 'wrong-long-password', usb, yes),
          throwsA(anything));
      await expectLater(
          OfflineRecovery.read(file, checkpoint, 'node', password,
              (_) => throw StateError('missing'), yes),
          throwsA(anything));
      await expectLater(
          OfflineRecovery.inspect({...file, 'wraps': []}, checkpoint),
          throwsA(anything));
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

      final draft =
          await vault.edit('create', 'dart', value: Uint8List.fromList([31]));
      final writer = OwnerSession();
      final t = await send(
          'dualBegin', {'draft': draft.upload, 'point': writer.publicKey});
      final expected = {
        'operation': 'rotate',
        'payloadHash': await OfflineRecovery.fingerprint(draft.next.head),
        'sessionKey': writer.publicKey,
        'requester': 'owner',
        'seconds': 60
      };
      final result = await send('dualCommit', {
        'approval': await draft.approve(phone, t),
        'proof': await writer.proof(vault.head, t, expected,
            preparedNext: draft.next.head)
      });
      final current = await draft.committed(result['change']);
      final now = await OfflineRecovery.anchor(current.head);
      final key = await OwnerFido.create(usb, yes);
      expect(await key.enroll(), current.head['policy']['factors'][1]);
      expect((await key.pair(current.head))['kind'], 'fido');
      for (final factor in [phone, key]) {
        expect(
            await current.open(factor, 'dart', result['box'], (nonce) async {
              final reader = OwnerSession();
              final request = await send(
                  'dualRead', {'nonce': nonce, 'point': reader.publicKey});
              final intent = current.actionIntent(
                  'dart',
                  'vault.read',
                  await OfflineRecovery.readDigest(nonce),
                  'owner',
                  reader.publicKey,
                  60);
              await expectLater(
                  current.approveAction(
                      factor, request, {...intent, 'requester': 'other'}),
                  throwsA(anything));
              return (await send('dualProof', {
                'approval':
                    await current.approveAction(factor, request, intent),
                'proof': await reader.proof(current.head, request, intent)
              }))['signature'];
            }),
            [31]);
      }
      await expectLater(OfflineRecovery.inspect(file, now), throwsA(anything));
      Future<Map<String, dynamic>> fetch(String id) =>
          send('dualBlock', {'id': id});
      final backup = await OfflineRecovery.exportOffline(
          result['cert'], now, fetch,
          previousRevision: 2);
      await expectLater(
          OfflineRecovery.exportOffline(result['cert'], now, fetch,
              previousRevision: 3),
          throwsA(anything));
      File('$path.backup').writeAsStringSync(jsonEncode(backup));
      final p = current.head['policy'];
      final recipient = await OfflineRecovery.enroll(
          p['scope'], p['factors'][1], password + '-next', usb, yes,
          current: current.head);
      File('$path.recipient').writeAsStringSync(jsonEncode(recipient));
      final rekey = await current.rekeyDual(
          p['factors'][0],
          p['factors'][1],
          recipient,
          await OfflineRecovery.fingerprint(recipient),
          (id) async => Uint8List.fromList([id == 'dart' ? 31 : 19]));
      expect(rekey.upload['blocks'].length, 2);
      final session = OwnerSession();
      final rotate = await send(
          'dualBegin', {'draft': rekey.upload, 'point': session.publicKey});
      final commit = await send('dualCommit', {
        'approval': await rekey.approve(key, rotate),
        'proof': await session.proof(
            current.head,
            rotate,
            {
              ...expected,
              'sessionKey': session.publicKey,
              'payloadHash': await OfflineRecovery.fingerprint(rekey.next.head)
            },
            preparedNext: rekey.next.head)
      });
      final rotated = await rekey.committed(commit['change']);
      expect(rotated.head['policy']['offline'], recipient);
    }, timeout: const Timeout(Duration(seconds: 110)));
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
