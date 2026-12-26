part of 'vault.dart';

void _check3(bool ok) {
  if (!ok) throw const AccessException(403, 'owner_denied');
}

Json _snapshot(Json x) => jsonDecode(canonicalJson(x)) as Json;
void _fields(Json x, String names) {
  final keys = names.split(' ');
  _check3(x.length == keys.length && keys.every(x.containsKey));
}

void _name3(String s) =>
    _check3(RegExp(r'^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$').hasMatch(s));
int _positive(dynamic v, [int max = 9007199254740991]) {
  _check3(v is int && v >= 1 && v <= max);
  return v as int;
}

Uint8List _binary3(String s, [int? n]) {
  final b = _decode(s);
  _check3(_encode(b) == s && (n == null || b.length == n));
  return b;
}

pc.ECPoint _point3(String k) {
  final b = _binary3(k, 65);
  _check3(b.first == 4);
  final x = _integer(b.sublist(1, 33)), y = _integer(b.sublist(33));
  final prime = BigInt.parse(
      'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
      radix: 16);
  _check3(x < prime && y < prime);
  final a = _curve.curve.fromBigInteger(x), c = _curve.curve.fromBigInteger(y);
  _check3(c * c == a * a * a + _curve.curve.a! * a + _curve.curve.b!);
  return _curve.curve.decodePoint(b)!;
}

Uint8List _msg3(String domain, Object data) => Uint8List.fromList(
    utf8.encode(canonicalJson(['access.owner.3', domain, data])));
void _signature3(String key, Uint8List message, String signature) {
  final der = _binary3(signature);
  _check3(der.length <= 72 && der[0] == 48 && der[1] == der.length - 2);
  var i = 2;
  BigInt part() {
    _check3(der[i++] == 2);
    final n = der[i++];
    _check3(n > 0 &&
        n <= 33 &&
        der[i] < 128 &&
        (n == 1 || der[i] != 0 || der[i + 1] >= 128));
    final value = _integer(der.sublist(i, i + n));
    i += n;
    _check3(value > BigInt.zero && value < _curve.n);
    return value;
  }

  final sig = pc.ECSignature(part(), part());
  final verifier = pc.ECDSASigner(pc.SHA256Digest())
    ..init(false, pc.PublicKeyParameter(pc.ECPublicKey(_point3(key), _curve)));
  _check3(i == der.length && verifier.verifySignature(message, sig));
}

void _policy3(Json p) {
  final dual = p.containsKey('offline');
  _fields(p,
      'v scope revision previous credentialVersion operations maxSeconds factors${dual ? " offline" : ""}');
  _check3(p['v'] is int && p['v'] == 3);
  final scope = p['scope'] as Json;
  _fields(scope, 'app tenant resource target audience targetKey updateKey');
  for (final k in ['app', 'tenant', 'resource', 'target', 'audience']) {
    _name3(scope[k]);
  }
  final keys = <String>{}, ids = <String>{};
  void key(String s) {
    _point3(s);
    _check3(keys.add(s));
  }

  key(scope['targetKey']);
  key(scope['updateKey']);
  final fs = p['factors'] as List;
  _positive(p['credentialVersion']);
  _positive(p['maxSeconds'], 300);
  if (_positive(p['revision']) == 1) {
    _check3(p['previous'] == 'genesis' && fs.length >= 2);
  } else {
    _binary3(p['previous'], 32);
  }
  final ops = p['operations'] as List;
  _check3(
      ops.isNotEmpty && ops.length <= 32 && ops.toSet().length == ops.length);
  for (final op in ops) {
    _name3(op);
  }
  int phones = 0, fidos = 0;
  for (final f in fs) {
    _fields(f, 'id kind sign wrap');
    final id = f['id'] as String;
    _check3(id.length >= 22 && id.length <= 1366 && ids.add(id));
    _binary3(id);
    key(f['sign']);
    key(f['wrap']);
    if (f['kind'] == 'phone') {
      phones++;
    } else {
      _check3(f['kind'] == 'fido');
      fidos++;
    }
  }
  if (dual) {
    final r = p['offline'] as Json;
    _check3(fs.length == 2 &&
        fs[0]['kind'] == 'phone' &&
        fs[1]['kind'] == 'fido' &&
        r['id'] == fs[1]['id'] &&
        r['sign'] == fs[1]['sign'] &&
        p['revision'] == p['credentialVersion'] &&
        p['maxSeconds'] == 60 &&
        (p['revision'] != 1 || r['parent'] == 'genesis') &&
        (canonicalJson(ops) == '["vault.manage"]' ||
            (ops.length == 2 &&
                ops[0] == 'vault.entry' &&
                ops[1].startsWith('id.'))));
    key(r['key']);
  }
  _check3(fs.isNotEmpty &&
      phones <= 1 &&
      fidos <= 2 &&
      (p['revision'] != 1 || phones == 1));
}

Json _pin3(Json local) {
  _fields(local, 'policy sealHash');
  _binary3(local['sealHash'], 32);
  _policy3(local['policy']);
  return local['policy'];
}

Future<SecretKey> _kek3(Uint8List shared, List<int> aad) async {
  try {
    _check3(shared.length == 32);
    return await Hkdf(hmac: Hmac.sha256(), outputLength: 32).deriveKey(
        secretKey: SecretKey(List.of(shared)),
        nonce: await _sha256(aad),
        info: utf8.encode('access.owner.3'));
  } finally {
    _wipe(shared);
  }
}

Future<String> _encrypt3(SecretKey key, List<int> aad, List<int> value) async =>
    _encode(
        (await AesGcm.with256bits().encrypt(value, secretKey: key, aad: aad))
            .concatenation());
Future<Uint8List> _decrypt3(SecretKey key, List<int> aad, String box) async =>
    Uint8List.fromList(await AesGcm.with256bits().decrypt(
        SecretBox.fromConcatenation(_binary3(box),
            nonceLength: 12, macLength: 16),
        secretKey: key,
        aad: aad));

/// Independently installed phone only. All local pins must come from trusted
/// rollback-protected storage. Display the complete text and require consent.
class OwnerPhone {
  final String alias;
  final Future<bool> Function(String signedIntent) confirm;
  const OwnerPhone(this.alias, this.confirm);
  Map<String, dynamic> get _args => {'alias': alias};
  Future<Json> enroll() async {
    _name3(alias);
    final result = (await hardwareChannel.invokeMapMethod<String, Uint8List>(
        'owner3.enroll', _args))!;
    final spki = result['publicKey']!;
    _check3(spki.length == 91);
    final sign = _encode(spki.sublist(26)),
        wrap = _encode(result['agreement']!);
    _point3(sign);
    _point3(wrap);
    _check3(sign != wrap);
    return {
      'id': await _digest(['phone', sign, wrap]),
      'kind': 'phone',
      'sign': sign,
      'wrap': wrap
    };
  }

  Future<Uint8List> _hardware(
          String method, Uint8List input, String reason) async =>
      (await hardwareChannel.invokeMethod<Uint8List>(
          'owner3.$method', {..._args, 'input': input, 'reason': reason}))!;
  Future<Uint8List> _agree(Json f, Uint8List point, String reason) =>
      _hardware('agree', point, reason);

  Future<Json> _own(Json local) async {
    final p = _pin3(local), f = await enroll();
    _check3((p['factors'] as List)
        .any((x) => canonicalJson(x) == canonicalJson(f)));
    return f;
  }

  Future<Json> _sign(Json f, Uint8List bytes, String reason) async {
    final sig = _encode(await _hardware('sign', bytes, reason));
    _signature3(f['sign'], bytes, sig);
    return {'id': f['id'], 'kind': 'phone', 'signature': sig};
  }

  Future<Json> pair(Json trustedPin) async {
    final local = _snapshot(trustedPin), f = await _own(local);
    if (local['policy'].containsKey('offline'))
      await OfflineRecovery._recipient(
          local['policy']['scope'], local['policy']['offline']);
    final bytes = _msg3('pair', local);
    _check3(await confirm(utf8.decode(bytes)));
    // Verify possession of the agreement key independently of signing.
    final k = _scalar3();
    final shared = await _agree(
        f, (_curve.G * k)!.getEncoded(false), 'Verify new owner key');
    try {
      _check3(shared.length == 32 &&
          _integer(shared) == (_point3(f['wrap']) * k)!.x!.toBigInteger());
    } finally {
      _wipe(shared);
    }
    return _sign(f, bytes, 'Pair owner roster');
  }

  static Future<void> _successor(Json local, Json next) async {
    final p = _pin3(local), q = _pin3(next);
    _check3(q['previous'] == await _digest(local) &&
        q['revision'] == p['revision'] + 1 &&
        q['credentialVersion'] == p['credentialVersion'] + 1 &&
        canonicalJson(p['scope']) == canonicalJson(q['scope']) &&
        next['sealHash'] != local['sealHash']);
    _check3(p.containsKey('offline') == q.containsKey('offline'));
    if (p.containsKey('offline')) {
      final a = p['offline'], b = q['offline'];
      await OfflineRecovery._recipient(q['scope'], b);
      _check3(
          canonicalJson(p['operations']) == canonicalJson(q['operations']) &&
              (p['factors'] as List).any((f) => (q['factors'] as List)
                  .any((g) => canonicalJson(f) == canonicalJson(g))));
      if (canonicalJson(a) != canonicalJson(b)) {
        _check3(b['parent'] == await _digest(local) &&
            a['key'] != b['key'] &&
            a['salt'] != b['salt']);
      }
    }
    for (final f in q['factors']) {
      for (final old in p['factors']) {
        if (canonicalJson(f) != canonicalJson(old)) {
          _check3(f['id'] != old['id'] &&
              ![old['sign'], old['wrap']]
                  .any((k) => k == f['sign'] || k == f['wrap']));
        }
      }
    }
  }

  static Future<void> _proof(Json f, Uint8List body, Json proof) async {
    _check3(f['kind'] == proof['kind'] && f['id'] == proof['id']);
    if (f['kind'] == 'phone') {
      _fields(proof, 'id kind signature');
      _signature3(f['sign'], body, proof['signature']);
      return;
    }
    _fields(proof, 'id kind signature client auth');
    final client = _binary3(proof['client']),
        auth = _binary3(proof['auth'], 37);
    const rp = 'owner.access.invalid';
    final expected = jsonEncode({
      'type': 'webauthn.get',
      'challenge': _encode(await _sha256(body)),
      'origin': 'https://$rp',
      'crossOrigin': false
    });
    _check3(utf8.decode(client) == expected &&
        auth[32] == 5 &&
        _encode(auth.sublist(0, 32)) ==
            _encode(await _sha256(utf8.encode(rp))));
    _signature3(
        f['sign'],
        Uint8List.fromList([...auth, ...await _sha256(client)]),
        proof['signature']);
  }

  /// Install only after independently comparing the entire initial pin digest.
  static Future<Json> provision(
      String trustedHash, Json initial, Json sealed, List proofs) async {
    final p = _snapshot(initial), fs = _pin3(p)['factors'] as List;
    _check3(p['policy']['revision'] == 1 &&
        trustedHash == await _digest(p) &&
        canonicalJson(p) == canonicalJson(await pin(p['policy'], sealed)) &&
        fs.length == proofs.length);
    for (var i = 0; i < fs.length; i++) {
      await _proof(fs[i], _msg3('pair', p), proofs[i]);
    }
    return p;
  }

  /// Verify one committed transition before atomic replacement of local state.
  static Future<Json> advance(Json current, Json change) async {
    final local = _snapshot(current), c = _snapshot(change);
    _fields(c, 'ticket approval rotation committed ack');
    final p = _pin3(local),
        rotation = c['rotation'],
        ticket = c['ticket'],
        approval = c['approval'];
    _fields(rotation, 'next sealed proofs');
    final next = rotation['next'], committed = _positive(c['committed']);
    await _review(local, ticket, preparedNext: next, at: committed);
    _check3(canonicalJson(next) ==
        canonicalJson(await pin(next['policy'], rotation['sealed'])));
    final r = ticket['request'], fs = p['factors'] as List;
    _signature3(
        p['scope']['targetKey'], _msg3('commit', [r, committed]), c['ack']);
    await _proof(fs.singleWhere((f) => f['id'] == approval['id']),
        _msg3('approve', r), approval);
    if (p.containsKey('offline'))
      _check3((next['policy']['factors'] as List)
          .any((f) => f['id'] == approval['id']));
    final added = (next['policy']['factors'] as List)
        .where((f) => !fs.any((old) => old['id'] == f['id']))
        .toList();
    final proofs = rotation['proofs'] as List;
    _check3(proofs.length == added.length);
    for (var i = 0; i < added.length; i++) {
      await _proof(added[i], _msg3('pair', next), proofs[i]);
    }
    return next as Json;
  }

  static Future<int> verifyUpdate(Json current, String component, int floor,
      Uint8List bytes, Json release) async {
    final scope = _pin3(_snapshot(current))['scope'], r = _snapshot(release);
    _fields(r, 'component version artifactHash signature');
    _name3(component);
    final version = _positive(r['version']);
    _check3(floor >= 0 &&
        version > floor &&
        component == r['component'] &&
        r['artifactHash'] == _encode(await _sha256(bytes)));
    _signature3(
        scope['updateKey'],
        _msg3('software', [scope, component, version, r['artifactHash']]),
        r['signature']);
    return version;
  }

  static Future<String> review(Json trustedPin, Json ticket,
          {Json? preparedNext}) =>
      _review(trustedPin, ticket, preparedNext: preparedNext);

  static Future<String> _review(Json trustedPin, Json ticket,
      {Json? preparedNext, int? at}) async {
    final local = _snapshot(trustedPin),
        t = _snapshot(ticket),
        next = preparedNext == null ? null : _snapshot(preparedNext);
    final p = _pin3(local);
    _fields(t, 'request signature');
    final r = t['request'] as Json;
    _fields(r,
        'v scope revision policyHash sealHash credentialVersion nonce issued expires mode intent');
    final i = r['intent'] as Json;
    final scoped = p.containsKey('offline') && r['mode'] == 'execute';
    if (p.containsKey('offline'))
      await OfflineRecovery._recipient(p['scope'], p['offline']);
    _fields(i,
        'operation payloadHash requester sessionKey seconds${scoped ? " item version" : ""}');
    if (scoped) {
      _name3(i['item']);
      _positive(i['version']);
      _check3(p['operations'][0] == 'vault.manage' &&
          _vaultActions.contains(i['operation']));
      if (i['operation'] == 'vault.suspend') {
        final hashes = await Future.wait(
            (p['factors'] as List).map((f) => _digest(['suspend', f['id']])));
        _check3(i['item'] == 'all' &&
            i['version'] == p['revision'] &&
            hashes.contains(i['payloadHash']));
      }
    }
    _name3(i['operation']);
    _name3(i['requester']);
    _positive(i['seconds'], p['maxSeconds']);
    _point3(i['sessionKey']);
    _binary3(i['payloadHash'], 32);
    _binary3(r['nonce'], 32);
    _check3(r['v'] == 3 &&
        r['revision'] == p['revision'] &&
        r['credentialVersion'] == p['credentialVersion'] &&
        r['policyHash'] == await _digest(p) &&
        r['sealHash'] == local['sealHash'] &&
        canonicalJson(r['scope']) == canonicalJson(p['scope']));
    final issued = _positive(r['issued']),
        expires = _positive(r['expires']),
        now = at ?? DateTime.now().millisecondsSinceEpoch ~/ 1000;
    _check3(issued <= now && now < expires && expires - issued <= 60);
    _signature3(p['scope']['targetKey'], _msg3('challenge', r), t['signature']);
    if (next == null) {
      _check3(r['mode'] == 'execute' &&
          (scoped || (p['operations'] as List).contains(i['operation'])));
    } else {
      await _successor(local, next);
      _check3(r['mode'] == 'rotate' &&
          i['operation'] == 'rotate' &&
          i['payloadHash'] == await _digest(next));
    }
    return canonicalJson([r, if (next != null) next]);
  }

  Future<Json> approve(Json trustedPin, Json ticket,
      {Json? preparedNext}) async {
    final local = _snapshot(trustedPin),
        t = _snapshot(ticket),
        next = preparedNext == null ? null : _snapshot(preparedNext);
    final f = await _own(local);
    _check3(await confirm(await review(local, t, preparedNext: next)));
    await review(local, t, preparedNext: next);
    final a = await _sign(
        f, _msg3('approve', t['request']), 'Approve reviewed owner request');
    await review(local, t, preparedNext: next);
    return a;
  }

  static BigInt _scalar3() {
    BigInt k;
    do {
      k = _integer(_random(32));
    } while (k == BigInt.zero || k >= _curve.n);
    return k;
  }

  static Future<Json> sealLocal(Json trustedPolicy, Uint8List plaintext) async {
    final p = _snapshot(trustedPolicy);
    _policy3(p);
    if (p.containsKey('offline'))
      await OfflineRecovery._recipient(p['scope'], p['offline']);
    _check3(plaintext.isNotEmpty && plaintext.length <= 48000);
    final h = await _digest(p), root = _random(32);
    try {
      final wraps = <Json>[];
      for (final f in p['factors']) {
        final k = _scalar3(), e = _encode((_curve.G * k)!.getEncoded(false));
        final shared = _bytes32((_point3(f['wrap']) * k)!.x!.toBigInteger()!);
        final aad = _msg3('wrap', [h, f['id'], e]);
        wraps.add({
          'id': f['id'],
          'ephemeral': e,
          'box': await _encrypt3(await _kek3(shared, aad), aad, root)
        });
      }
      return {
        'policyHash': h,
        'wraps': wraps,
        'box': await _encrypt3(SecretKey(root), _msg3('data', h), plaintext)
      };
    } finally {
      _wipe(root);
    }
  }

  static Future<Json> pin(Json trustedPolicy, Json sealed) async {
    final p = _snapshot(trustedPolicy), s = _snapshot(sealed);
    _policy3(p);
    if (p.containsKey('offline'))
      await OfflineRecovery._recipient(p['scope'], p['offline']);
    if (s.containsKey('catalog')) {
      _fields(s, 'policyHash wraps box catalog');
      _check3(canonicalJson(p['operations']) == '["vault.manage"]');
      OwnerVault.checkCatalog(p, s['catalog']);
    } else {
      _fields(s, 'policyHash wraps box');
    }
    final wraps = s['wraps'] as List, fs = p['factors'] as List;
    _check3(s['policyHash'] == await _digest(p) &&
        wraps.length == fs.length &&
        _binary3(s['box']).length > 28 &&
        s['box'].length <= 90000);
    for (var i = 0; i < fs.length; i++) {
      final w = wraps[i];
      _fields(w, 'id ephemeral box');
      _point3(w['ephemeral']);
      _binary3(w['box'], 60);
      _check3(w['id'] == fs[i]['id']);
    }
    return {'policy': p, 'sealHash': await _digest(s)};
  }

  Future<Uint8List> open(Json trustedPin, Json sealed,
      Future<String> Function(String nonce) freshness) async {
    final local = _snapshot(trustedPin),
        s = _snapshot(sealed),
        f = await _own(local);
    _check3(
        canonicalJson(await pin(local['policy'], s)) == canonicalJson(local));
    final timer = Stopwatch()..start();
    final start = DateTime.now(), nonce = _encode(_random(32));
    final sig = await freshness(nonce);
    _signature3(local['policy']['scope']['targetKey'],
        _msg3('current', [await _digest(local), nonce]), sig);
    void live() {
      final elapsed = DateTime.now().difference(start);
      _check3(!elapsed.isNegative &&
          elapsed.inSeconds < 60 &&
          timer.elapsed.inSeconds < 60);
    }

    live();
    _check3(await confirm(canonicalJson(['open', local])));
    live();
    final w = (s['wraps'] as List).singleWhere((x) => x['id'] == f['id']);
    final aad = _msg3('wrap', [s['policyHash'], f['id'], w['ephemeral']]);
    final shared = await _agree(
        f, _binary3(w['ephemeral'], 65), 'Open reviewed owner item');
    final root = await _decrypt3(await _kek3(shared, aad), aad, w['box']);
    try {
      live();
      return await _decrypt3(
          SecretKey(root), _msg3('data', s['policyHash']), s['box']);
    } finally {
      _wipe(root);
    }
  }
}
