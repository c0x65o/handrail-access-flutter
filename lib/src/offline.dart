part of 'vault.dart';

const _vaultActions = {
  'vault.ai',
  'vault.ssh',
  'vault.session',
  'vault.read',
  'vault.suspend'
};

/// Installed local USB bridge only. Never implement this callback via a relay.
/// Uses the same private-pipe requests as the Node SDK bin/owner.py helper.
typedef LocalRecoveryUsb = Future<Json> Function(Json request);

class OfflineRecovery {
  static String generatePassword() => _encode(_random(24));
  static Future<String> fingerprint(Json recipient) => _digest(recipient);
  static Future<String> readDigest(String challenge) async {
    _binary3(challenge, 32);
    return _digest(['read', challenge]);
  }

  static Future<void> _recipient(Json scope, Json r) async {
    _fields(scope, 'app tenant resource target audience targetKey updateKey');
    for (final k in ['app', 'tenant', 'resource', 'target', 'audience']) {
      _name3(scope[k]);
    }
    _fields(r, 'format id sign key salt parent proof');
    _check3(r['format'] == 'dual.1' &&
        r['id'].length >= 22 &&
        r['id'].length <= 1366);
    _binary3(r['id']);
    _binary3(r['salt'], 32);
    if (r['parent'] != 'genesis') _binary3(r['parent'], 32);
    final keys = {scope['targetKey'], scope['updateKey'], r['sign'], r['key']};
    _check3(keys.length == 4);
    for (final k in keys) {
      _point3(k);
    }
    await OwnerPhone._proof(
        {'kind': 'fido', 'id': r['id'], 'sign': r['sign']},
        _msg3('offline.enroll',
            [scope, r['parent'], r['id'], r['salt'], r['key']]),
        r['proof']);
  }

  static Future<Json> anchor(Json trustedHead) async {
    final h = _snapshot(trustedHead), p = _pin3(h);
    _check3(p.containsKey('offline') && p['operations'][0] == 'vault.manage');
    await _recipient(p['scope'], p['offline']);
    return {
      'scope': p['scope'],
      'head': await _digest(h),
      'revision': p['revision'],
      'recipientHash': await _digest(p['offline'])
    };
  }

  static Future<BigInt> _derive(
      Json scope, Json r, String password, LocalRecoveryUsb usb) async {
    final pass = utf8.encode(password);
    _check3(utf8.decode(pass) == password &&
        password.runes.length >= 16 &&
        password.trim().isNotEmpty &&
        pass.length <= 1024);
    final salt = _binary3(r['salt'], 32);
    final secret = await _prf3(r, usb, 'offline');
    try {
      final stretched = await _stretch(pass, salt);
      try {
        final key = await Hkdf(hmac: Hmac.sha256(), outputLength: 32).deriveKey(
            secretKey: SecretKey(secret),
            nonce: stretched,
            info: _msg3('offline.key', [scope, r['id'], r['salt']]));
        final d = _integer(await key.extractBytes());
        _check3(d > BigInt.zero && d < _curve.n);
        return d;
      } finally {
        _wipe(stretched);
      }
    } finally {
      _wipe(secret);
      _wipe(pass);
    }
  }

  static Future<Uint8List> _stretch(Uint8List pass, Uint8List salt) =>
      Isolate.run(() {
        final kdf = pc.Scrypt()
          ..init(pc.ScryptParameters(32768, 8, 3, 32, salt));
        return kdf.process(pass);
      });
  static Future<Json> enroll(Json trustedScope, Json fido, String password,
      LocalRecoveryUsb usb, Future<bool> Function(String) confirm,
      {Json? current}) async {
    final s = _snapshot(trustedScope), f = _snapshot(fido);
    _check3(f['kind'] == 'fido');
    final parent =
        current == null ? 'genesis' : (await anchor(current))['head'];
    if (current != null)
      _check3(canonicalJson(current['policy']['scope']) == canonicalJson(s));
    final r = <String, dynamic>{
      'format': 'dual.1',
      'id': f['id'],
      'sign': f['sign'],
      'salt': _encode(_random(32)),
      'parent': parent
    };
    _check3(
        await confirm(canonicalJson(['enroll offline', s, parent, f['id']])));
    final d = await _derive(s, r, password, usb);
    r['key'] = _encode((_curve.G * d)!.getEncoded(false));
    final body =
        _msg3('offline.enroll', [s, parent, f['id'], r['salt'], r['key']]);
    _check3(await confirm(utf8.decode(body)));
    r['proof'] = await usb({
      'action': 'assert',
      'id': f['id'],
      'challenge': _encode(await _sha256(body))
    });
    await _recipient(s, r);
    return r;
  }

  // RFC 7518 ECDH-ES direct agreement, A256GCM and protected context.
  static Future<Json> _header(
          Json scope, Json r, String id, int revision, Uint8List point) async =>
      {
        'alg': 'ECDH-ES',
        'enc': 'A256GCM',
        'apu': _encode(
            _msg3('offline.item', [await _digest(scope), id, revision])),
        'apv': await _digest(r),
        'epk': {
          'kty': 'EC',
          'crv': 'P-256',
          'x': _encode(point.sublist(1, 33)),
          'y': _encode(point.sublist(33))
        }
      };
  static Future<SecretKey> _cek(Uint8List shared, Json h) async {
    List<int> framed(List<int> b) =>
        [...(ByteData(4)..setUint32(0, b.length)).buffer.asUint8List(), ...b];
    try {
      return SecretKey(await _sha256([
        0,
        0,
        0,
        1,
        ...shared,
        ...framed(utf8.encode('A256GCM')),
        ...framed(_binary3(h['apu'])),
        ...framed(_binary3(h['apv'])),
        0,
        0,
        1,
        0
      ]));
    } finally {
      _wipe(shared);
    }
  }

  static Future<Json> _seal(Json p, String id, Uint8List value) async {
    final k = OwnerPhone._scalar3(), r = p['offline'];
    final h = await _header(
        p['scope'], r, id, p['revision'], (_curve.G * k)!.getEncoded(false));
    final aad = _encode(utf8.encode(canonicalJson(h)));
    final shared = _bytes32((_point3(r['key']) * k)!.x!.toBigInteger()!);
    final box = await AesGcm.with256bits().encrypt(value,
        secretKey: await _cek(shared, h), aad: utf8.encode(aad));
    return {
      'format': 'access.offline.block.1',
      'jwe': [
        aad,
        '',
        _encode(box.nonce),
        _encode(box.cipherText),
        _encode(box.mac.bytes)
      ].join('.')
    };
  }

  static Future<Json> _checkBlock(Json b, Json scope, Json r, Json row) async {
    _fields(b, 'format jwe');
    _check3(b['format'] == 'access.offline.block.1' &&
        await _digest(b) == row['offlineHash'] &&
        b['jwe'].length <= 75000);
    final parts = (b['jwe'] as String).split('.');
    _check3(parts.length == 5 &&
        parts[1].isEmpty &&
        parts[3].isNotEmpty &&
        parts[3].length <= 64000);
    final epk = jsonDecode(utf8.decode(_binary3(parts.first)))['epk'];
    final point = Uint8List.fromList(
        [4, ..._binary3(epk['x'], 32), ..._binary3(epk['y'], 32)]);
    _point3(_encode(point));
    final h = await _header(scope, r, row['id'], row['revision'], point);
    _check3(parts.first == _encode(utf8.encode(canonicalJson(h))));
    _binary3(parts[2], 12);
    _binary3(parts[3]);
    _binary3(parts[4], 16);
    return h;
  }

  static Future<void> _verify(Json cert, Json expected) async {
    _fields(cert, 'manifest recipient signature');
    _fields(expected, 'scope head revision recipientHash');
    final m = cert['manifest'], r = cert['recipient'];
    _fields(m, 'scope head revision recipientHash format created entries');
    for (final k in expected.keys) {
      _check3(canonicalJson(expected[k]) == canonicalJson(m[k]));
    }
    _binary3(m['head'], 32);
    _positive(m['revision']);
    _check3(m['format'] == 'access.offline.1' &&
        await _digest(r) == m['recipientHash'] &&
        _positive(m['created']) <=
            DateTime.now().millisecondsSinceEpoch ~/ 1000);
    await _recipient(m['scope'], r);
    _signature3(expected['scope']['targetKey'], _msg3('offline.snapshot', m),
        cert['signature']);
    var last = '';
    for (final row in m['entries'] as List) {
      _fields(row, 'id revision offlineHash');
      _name3(row['id']);
      _name3('id.${row['id']}');
      _binary3(row['offlineHash'], 32);
      _check3(last.compareTo(row['id']) < 0 &&
          _positive(row['revision'], m['revision']) > 1);
      last = row['id'];
    }
  }

  static Future<Json> exportOffline(
      Json certificate, Json expected, Future<Json> Function(String) fetch,
      {required int previousRevision}) async {
    final cert = _snapshot(certificate),
        m = cert['manifest'],
        blocks = <Json>[];
    await _verify(cert, _snapshot(expected));
    _check3(previousRevision >= 0 && m['revision'] > previousRevision);
    for (final row in m['entries']) {
      final b = _snapshot(await fetch(row['offlineHash']));
      await _checkBlock(b, m['scope'], cert['recipient'], row);
      blocks.add(b);
    }
    return {...cert, 'blocks': blocks};
  }

  static Future<int> inspect(Json input, Json expected) async {
    final cert = _snapshot(input), blocks = cert.remove('blocks') as List;
    await _verify(cert, _snapshot(expected));
    final m = cert['manifest'], rows = m['entries'] as List;
    _check3(rows.length == blocks.length);
    for (var i = 0; i < rows.length; i++) {
      await _checkBlock(blocks[i], m['scope'], cert['recipient'], rows[i]);
    }
    return DateTime.now().millisecondsSinceEpoch ~/ 1000 -
        (m['created'] as int);
  }

  static Future<Uint8List> read(
      Json input,
      Json current,
      String id,
      String password,
      LocalRecoveryUsb usb,
      Future<bool> Function(String) confirm,
      {Json? prior}) async {
    final f = _snapshot(input), m = f['manifest'], r = f['recipient'];
    if (prior != null) {
      _fields(current, 'scope head revision recipientHash');
      _binary3(current['head'], 32);
      _binary3(current['recipientHash'], 32);
      _check3(
          canonicalJson(current['scope']) == canonicalJson(prior['scope']) &&
              _positive(current['revision']) > prior['revision']);
    }
    final age = await inspect(f, prior ?? current);
    final index = (m['entries'] as List).indexWhere((x) => x['id'] == id);
    _check3(index >= 0 &&
        await confirm(canonicalJson([
          prior == null ? 'offline read' : 'historical offline read',
          m['scope'],
          m['head'],
          m['revision'],
          m['created'],
          age,
          id
        ])));
    final d = await _derive(m['scope'], r, password, usb);
    _check3(_encode((_curve.G * d)!.getEncoded(false)) == r['key']);
    final parts = (f['blocks'][index]['jwe'] as String).split('.');
    final h = jsonDecode(utf8.decode(_binary3(parts.first))), epk = h['epk'];
    final point = _point3(
        _encode([4, ..._binary3(epk['x'], 32), ..._binary3(epk['y'], 32)]));
    final shared = _bytes32((point * d)!.x!.toBigInteger()!);
    final box = SecretBox(_binary3(parts[3]),
        nonce: _binary3(parts[2], 12), mac: Mac(_binary3(parts[4], 16)));
    return Uint8List.fromList(await AesGcm.with256bits().decrypt(box,
        secretKey: await _cek(shared, h), aad: utf8.encode(parts.first)));
  }
}

Future<Uint8List> _prf3(Json f, LocalRecoveryUsb usb, String action) async {
  final challenge = _encode(_random(32));
  final a =
      await usb({'action': action, 'id': f['id'], 'challenge': challenge});
  _fields(a, 'id kind auth client signature secret');
  final auth = _binary3(a['auth']), client = _binary3(a['client']);
  const rp = 'owner.access.invalid';
  _check3(a['id'] == f['id'] &&
      a['kind'] == 'fido' &&
      auth.length > 37 &&
      auth[32] == 133 &&
      _encode(auth.sublist(0, 32)) == _encode(await _sha256(utf8.encode(rp))) &&
      utf8.decode(client) ==
          jsonEncode({
            'type': 'webauthn.get',
            'challenge': challenge,
            'origin': 'https://$rp',
            'crossOrigin': false
          }));
  _signature3(f['sign'],
      Uint8List.fromList([...auth, ...await _sha256(client)]), a['signature']);
  return _binary3(a['secret'], 32);
}

/// Desktop only. Package the independently verified helper with the app.
/// Prompt locally, return null for built-in UV, throw to cancel.
class InstalledUsb {
  final String python, helper;
  final Future<String?> Function() localPin;
  const InstalledUsb(this.python, this.helper, this.localPin);
  Future<Json> call(Json request) async {
    _check3(File(python).isAbsolute && File(helper).isAbsolute);
    final input = jsonEncode({...request, 'pin': await localPin()});
    final process = await Process.start(python, ['-I', helper],
        includeParentEnvironment: false);
    try {
      final reply = process.stdout.transform(utf8.decoder).join();
      final errors = process.stderr.drain<void>();
      process.stdin.write(input);
      await process.stdin.close();
      _check3(
          await process.exitCode.timeout(const Duration(seconds: 120)) == 0);
      await errors;
      return jsonDecode(await reply) as Json;
    } finally {
      process.kill();
    }
  }
}

/// Installed workstation. Reuses the signed review and freshness rules for
/// OwnerPhone, with a UV/PRF authenticator instead of mobile hardware.
class OwnerFido extends OwnerPhone {
  final LocalRecoveryUsb usb;
  final Json _factor;
  OwnerFido(Json trustedFactor, this.usb, Future<bool> Function(String) confirm)
      : _factor = _snapshot(trustedFactor),
        super('usb', confirm) {
    _fields(_factor, 'id kind sign wrap');
    _check3(_factor['kind'] == 'fido');
    _point3(_factor['sign']);
    _point3(_factor['wrap']);
  }
  static Future<OwnerFido> create(
      LocalRecoveryUsb usb, Future<bool> Function(String) confirm) async {
    _check3(await confirm('Create a new Access owner USB credential'));
    final f = _snapshot(await usb({'action': 'create'}));
    _fields(f, 'id sign');
    _point3(f['sign']);
    final d = await _deriveOnline(f, usb);
    return OwnerFido({
      ...f,
      'kind': 'fido',
      'wrap': _encode((_curve.G * d)!.getEncoded(false))
    }, usb, confirm);
  }

  static Future<BigInt> _deriveOnline(Json f, LocalRecoveryUsb usb) async {
    final bytes = await _prf3(f, usb, 'derive');
    try {
      final d = _integer(bytes);
      _check3(d > BigInt.zero && d < _curve.n);
      return d;
    } finally {
      _wipe(bytes);
    }
  }

  @override
  Future<Json> enroll() async => _snapshot(_factor);
  @override
  Future<Uint8List> _agree(Json f, Uint8List point, String reason) async {
    final d = await _deriveOnline(f, usb);
    _check3(_encode((_curve.G * d)!.getEncoded(false)) == f['wrap']);
    return _bytes32((_point3(_encode(point)) * d)!.x!.toBigInteger()!);
  }

  @override
  Future<Json> _sign(Json f, Uint8List bytes, String reason) async {
    final proof = _snapshot(await usb({
      'action': 'assert',
      'id': f['id'],
      'challenge': _encode(await _sha256(bytes))
    }));
    await OwnerPhone._proof(f, bytes, proof);
    return proof;
  }
}
