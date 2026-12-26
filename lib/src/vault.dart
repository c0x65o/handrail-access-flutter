import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:math';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/services.dart';
import 'package:pointycastle/ecc/curves/secp256r1.dart';

import "package:pointycastle/export.dart" as pc;
part "owner.dart";
part "owner_vault.dart";
part "offline.dart";

typedef Json = Map<String, dynamic>;

/// A refused or failed request. [code] is stable, for example `expired_or_used`.
class AccessException implements Exception {
  final int status;
  final String code;
  const AccessException(this.status, this.code);
  @override
  String toString() => 'Handrail Access: $code';
}

// All native calls, including invokeMapMethod, pass through invokeMethod.
const MethodChannel hardwareChannel = _HardwareChannel();

class _HardwareChannel extends MethodChannel {
  const _HardwareChannel() : super('handrail_access');

  @override
  Future<T?> invokeMethod<T>(String method, [dynamic arguments]) async {
    try {
      return await super.invokeMethod<T>(method, arguments);
    } on PlatformException catch (error) {
      if (error.code != 'unsupported_android') rethrow;
      throw const AccessException(501, 'unsupported_android');
    }
  }
}

/// How sensitive an item is. The value is bound into its ciphertext.
enum Sensitivity { protected, critical }

/// Public half of a key or phone. It contains no secret.
class AccessDevice {
  final Json _json;
  const AccessDevice._(this._json);
  String get id => _json['id'] as String;
  String get kind => _json['kind'] as String;
  String get label => _json['label'] as String;

  Future<String> _code(AccessCeremony c) => _pairingCode(c.vaultId, id);
}

/// One pending approval. Your backend creates it with its consumer credential
/// and sends this JSON to the signed-in user's phone, or shows it as a QR code.
class AccessCeremony {
  final Json _json;
  AccessCeremony(Json json) : _json = Map.unmodifiable(json);
  factory AccessCeremony.parse(String source) =>
      AccessCeremony(jsonDecode(source) as Json);

  String get ticket => _json['ticket'] as String;
  String get operation => _json['operation'] as String;
  DateTime get expiresAt => DateTime.parse(_json['expiresAt'] as String);
  Json get _vault => _json['vault'] as Json;
  String get vaultId => _vault['id'] as String;

  /// `not_configured`, `onboarding` or `active`.
  String get vaultStatus => _vault['status'] as String;
  List<AccessDevice> get devices => _devices('devices');

  /// Devices that joined and are waiting for a person to admit them.
  List<AccessDevice> get candidates => _devices('candidates');
  List<AccessDevice> _devices(String key) =>
      [for (final d in _vault[key] as List) AccessDevice._(d as Json)];

  /// Show every field to the person before calling [AccessVault.approveGrant].
  GrantRequest? get grant =>
      _json['grant'] == null ? null : GrantRequest._(_json['grant'] as Json);
}

class GrantRequest {
  final String id, item, audience, reason;
  final int version, seconds;
  GrantRequest._(Json j)
      : id = j['id'] as String,
        item = j['item'] as String,
        audience = j['audience'] as String,
        reason = j['reason'] as String,
        version = j['version'] as int,
        seconds = j['seconds'] as int;
}

class ItemInput {
  final String item, label;
  final List<int> value;
  final Sensitivity sensitivity;

  /// 1 for a new item. The current version plus one for an update.
  final int version;
  const ItemInput(this.item, this.value,
      {required this.sensitivity, this.label = '', this.version = 1});
}

/// The committed result. Send [receipt] to your backend to verify once.
class AccessOutcome {
  final String receipt, head, vaultStatus;

  /// Every device that can open the vault now. Show this after setup so the
  /// person can spot one they do not recognize.
  final List<AccessDevice> devices;
  AccessOutcome._(Json r)
      : receipt = r['receipt'] as String,
        head = r['head'] as String,
        vaultStatus = (r['vault'] as Json)['status'] as String,
        devices = [
          for (final d in (r['vault'] as Json)['devices'] as List)
            AccessDevice._(d as Json)
        ];
}

class JoinedDevice {
  final AccessOutcome outcome;
  final AccessDevice device;

  /// Show this on the phone for the owner to compare.
  final String pairingCode;
  const JoinedDevice._(this.outcome, this.device, this.pairingCode);
}

class UnsealedItem {
  final AccessOutcome outcome;
  final int version;

  /// Plaintext. Overwrite it when finished.
  final Uint8List value;
  const UnsealedItem._(this.outcome, this.version, this.value);
}

class ApprovedGrant {
  final AccessOutcome outcome;

  /// One-use secret. Deliver it only to the backend that asked.
  final String token;
  const ApprovedGrant._(this.outcome, this.token);
}

/// Ask the person whether [device] shows this same pairing [code].
typedef ConfirmDevice = FutureOr<bool> Function(
    AccessDevice device, String code);

/// A phone's in-app access to v2 vaults, with no command line.
///
/// [alias] names two device-bound P-256 keys protected by Face ID and the
/// Secure Enclave, or by Class 3 biometrics on Android. Each operation prompts.
class AccessVault {
  final String alias;

  /// Shown to the owner while pairing.
  final String label;

  /// Broker origin compiled into the app. Defaults to production. Never take it
  /// from a server response: whoever answers could substitute a vault root.
  final Uri? url;

  /// Pin the global master's device ID to refuse a changed escrow key.
  final String? masterId;
  const AccessVault(this.alias, {required this.label, this.url, this.masterId});

  // --- Device identity and pairing ---------------------------------------
  Future<AccessDevice> device() async {
    final keys = (await hardwareChannel
        .invokeMapMethod<String, Uint8List>('enroll', {'alias': alias}))!;
    final record = <String, dynamic>{
      'kind': 'mobile_ecdh',
      'label': label,
      'publicKey': _encode(keys['publicKey']!),
      'agreement': _encode(keys['agreement']!),
    };
    return AccessDevice._({...record, 'id': await _deviceId(record)});
  }

  /// Introduce this phone. Show [JoinedDevice.pairingCode] while the owner
  /// compares it. The phone has no access until they admit it.
  ///
  /// If the vault already has devices, [confirmExisting] must ask the person
  /// whether they set up each one. A first-time owner should see none. This
  /// stops them joining a vault that someone else set up first.
  Future<JoinedDevice> join(AccessCeremony ceremony,
      {ConfirmDevice? confirmExisting}) async {
    _expect(ceremony, ['join']);
    final c = await refresh(ceremony);
    for (final d in c.devices) {
      if (confirmExisting == null ||
          !await confirmExisting(d, await d._code(c))) {
        throw const AccessException(403, 'existing_device_not_confirmed');
      }
    }
    final self = await device();
    final outcome = AccessOutcome._(await _finish(
        c, self, {'op': 'join', 'device': _record(self)}, 'Pair this phone'));
    return JoinedDevice._(outcome, self, await self._code(c));
  }

  /// Reload a ceremony to see devices that joined after it began.
  /// Fails unless the broker describes the same vault and operation.
  Future<AccessCeremony> refresh(AccessCeremony c) async {
    final fresh = AccessCeremony(await _post(c, 'status', {}));
    // Pairing codes depend on the vault ID, so a false one could force a match.
    if (fresh.vaultId != c.vaultId || fresh.operation != c.operation) {
      throw const AccessException(403, 'ceremony_mismatch');
    }
    return fresh;
  }

  /// Create the vault from this phone. Wraps a new random root to this phone,
  /// each confirmed device that joined, and the offline global master.
  Future<AccessOutcome> onboard(AccessCeremony ceremony,
      {ConfirmDevice? confirmDevice}) async {
    _expect(ceremony, ['onboard']);
    final c = await refresh(ceremony);
    final m = c._json['master'] as Json?;
    if (m == null) throw const AccessException(409, 'master_not_registered');
    final master = AccessDevice._(m);
    if (masterId != null && masterId != master.id) {
      throw const AccessException(403, 'master_mismatch');
    }
    final self = await device();
    final recipients = [self, master];
    for (final d in c.candidates) {
      if (confirmDevice != null && await confirmDevice(d, await d._code(c))) {
        recipients.add(d);
      }
    }
    final root = _random(32);
    try {
      return AccessOutcome._(await _finish(
          c,
          self,
          {
            'op': 'onboard',
            'device': _record(self),
            'wraps': [
              for (final d in recipients) await _wrapRoot(c.vaultId, d, root)
            ],
          },
          'Create your secure vault'));
    } finally {
      _wipe(root);
    }
  }

  // --- Items --------------------------------------------------------------
  /// Finish a `put` or `update` ceremony.
  Future<AccessOutcome> seal(AccessCeremony c, ItemInput input) async {
    _expect(c, ['put', 'update']);
    return _withRoot(
        c,
        (self, root, _) async => AccessOutcome._(await _finish(
            c,
            self,
            {'op': c.operation, ...await _sealItem(c.vaultId, root, input)},
            'Save ${input.item}')));
  }

  /// Seal up to 200 existing values together. All commit, or none do.
  Future<AccessOutcome> migrate(
      AccessCeremony c, List<ItemInput> inputs) async {
    _expect(c, ['migrate']);
    return _withRoot(
        c,
        (self, root, _) async => AccessOutcome._(await _finish(
            c,
            self,
            {
              'op': 'migrate',
              'items': [
                for (final i in inputs) await _sealItem(c.vaultId, root, i)
              ],
            },
            'Secure ${inputs.length} items')));
  }

  Future<UnsealedItem> unseal(AccessCeremony c, String item,
      {int? version}) async {
    _expect(c, ['get']);
    final self = await device();
    final r = await _finish(
        c,
        self,
        {'op': 'get', 'item': item, if (version != null) 'version': version},
        'Read $item');
    final sealed = r['item'] as Json;
    if (sealed['item'] != item) {
      throw const AccessException(502, 'invalid_response');
    }
    final root = await _root(c.vaultId, self, r['keys'] as Json);
    try {
      return UnsealedItem._(AccessOutcome._(r), sealed['version'] as int,
          await _openItem(c.vaultId, root, sealed));
    } finally {
      _wipe(root);
    }
  }

  // --- Grants -------------------------------------------------------------
  /// Release one item, once, to the audience in [AccessCeremony.grant].
  Future<ApprovedGrant> approveGrant(AccessCeremony c) async {
    _expect(c, ['grant']);
    final g = c.grant!;
    // What the person reviewed must be what the broker holds.
    if (canonicalJson((await refresh(c))._json['grant']) !=
        canonicalJson(c._json['grant'])) {
      throw const AccessException(403, 'grant_mismatch');
    }
    return _withRoot(c, (self, root, unlocked) async {
      final sealed = unlocked['item'] as Json;
      if (sealed['item'] != g.item || sealed['version'] != g.version) {
        throw const AccessException(502, 'invalid_response');
      }
      final value = await _openItem(c.vaultId, root, sealed);
      final secret = _encode(_random(32));
      try {
        final proof = await _digest(['access/v2/grant', secret]);
        final key =
            await _hkdf(_decode(secret), utf8.encode(c.vaultId), 'grant');
        final context = [
          c.vaultId, 'grant', g.id, g.item, g.version, g.audience, //
        ].join('/');
        final r = await _finish(
            c,
            self,
            {
              'op': 'grant',
              'grant': g.id,
              'item': g.item,
              'version': g.version,
              'audience': g.audience,
              'seconds': g.seconds,
              'hash': await _digest(proof),
              'box': await _seal(key, context, value),
            },
            'Allow ${g.audience} to read ${g.item} for ${g.seconds}s');
        return ApprovedGrant._(AccessOutcome._(r), '${g.id}.$secret');
      } finally {
        _wipe(value);
      }
    });
  }

  // --- Device lifecycle and recovery --------------------------------------
  Future<AccessOutcome> enrollDevice(
      AccessCeremony c, String id, ConfirmDevice confirm) async {
    _expect(c, ['enroll']);
    return _admit(c, id, confirm, {'op': 'enroll'}, 'Add a device');
  }

  Future<AccessOutcome> replaceDevice(
      AccessCeremony c, String target, String id, ConfirmDevice confirm) async {
    _expect(c, ['replace']);
    return _admit(c, id, confirm, {'op': 'replace', 'target': target},
        'Replace a device');
  }

  Future<AccessOutcome> _admit(AccessCeremony c, String id,
      ConfirmDevice confirm, Json action, String reason) async {
    final matches = c.candidates.where((d) => d.id == id);
    if (matches.isEmpty) {
      throw const AccessException(409, 'candidate_not_found');
    }
    if (!await confirm(matches.first, await matches.first._code(c))) {
      throw const AccessException(403, 'device_not_confirmed');
    }
    return _withRoot(
        c,
        (self, root, _) async => AccessOutcome._(await _finish(
            c,
            self,
            {
              ...action,
              'wrap': await _wrapRoot(c.vaultId, matches.first, root)
            },
            reason)));
  }

  /// Retire a device and cancel every outstanding grant in the vault.
  Future<AccessOutcome> revokeDevice(AccessCeremony c, String target) async {
    _expect(c, ['revoke']);
    return AccessOutcome._(await _finish(c, await device(),
        {'op': 'revoke', 'target': target}, 'Remove a device'));
  }

  /// Hardware-wrapped keys and ciphertext as JSON. It holds no plaintext.
  Future<String> exportRecoveryKit(AccessCeremony c) async {
    _expect(c, ['export']);
    final r = await _finish(
        c, await device(), {'op': 'export'}, 'Export the recovery kit');
    return const JsonEncoder.withIndent('  ').convert(r['kit']);
  }

  // --- Protocol -----------------------------------------------------------
  void _expect(AccessCeremony c, List<String> operations) {
    if (!operations.contains(c.operation)) {
      throw const AccessException(400, 'operation_mismatch');
    }
  }

  Future<T> _withRoot<T>(
      AccessCeremony c,
      Future<T> Function(AccessDevice, Uint8List root, Json unlocked)
          fn) async {
    final self = await device();
    final r = await _finish(
        c, self, {'op': 'unlock'}, 'Unlock your secure vault',
        unlock: true);
    final root = await _root(c.vaultId, self, r['keys'] as Json);
    try {
      return await fn(self, root, r);
    } finally {
      _wipe(root);
    }
  }

  Future<Uint8List> _hardware(
          String method, Uint8List input, String reason) async =>
      (await hardwareChannel.invokeMethod<Uint8List>(
          method, {'alias': alias, 'input': input, 'reason': reason}))!;

  Future<Json> _finish(
      AccessCeremony c, AccessDevice self, Json action, String reason,
      {bool unlock = false}) async {
    final nonce = await _digest(
        ['access/v2/nonce', c.ticket, unlock ? 'unlock' : 'finish']);
    final challenge =
        await _digest(['access/v2', c.vaultId, nonce, self.id, action]);
    final signature = await _hardware('sign', _decode(challenge), reason);
    return _post(c, 'finish', {
      'actor': self.id,
      'action': action,
      'proof': {'signature': _encode(signature)},
    });
  }

  Future<Uint8List> _root(String vaultId, AccessDevice self, Json keys) async {
    final wrap = keys['wrap'] as Json;
    if (wrap['device'] != self.id) {
      throw const AccessException(403, 'device_id_mismatch');
    }
    final shared = await _hardware('agree',
        _decode(wrap['ephemeral'] as String), 'Open your secure vault');
    final key = await _wrapKey(
        shared, wrap['ephemeral'] as String, self._json['agreement'] as String);
    return _open(key, '$vaultId/root/${self.id}', wrap['box'] as String);
  }

  Future<Json> _post(AccessCeremony c, String path, Json body) async {
    final base = url ?? Uri.https(_brokerHost);
    final loopback = ['127.0.0.1', 'localhost'].contains(base.host);
    if (base.scheme != 'https' && !(base.scheme == 'http' && loopback)) {
      throw const AccessException(400, 'insecure_url');
    }
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 10);
    try {
      final request =
          await client.postUrl(base.replace(path: '/v2/ceremonies/$path'));
      request.followRedirects = false;
      request.headers.contentType = ContentType.json;
      request.write(jsonEncode({'ticket': c.ticket, ...body}));
      final response =
          await request.close().timeout(const Duration(seconds: 30));
      final text = await utf8.decoder.bind(response).join();
      if (response.statusCode == 200) return jsonDecode(text) as Json;
      var code = 'unavailable';
      try {
        code = (jsonDecode(text) as Json)['error'] as String;
      } catch (_) {
        // A proxy error page has no code.
      }
      throw AccessException(response.statusCode, code);
    } finally {
      client.close(force: true);
    }
  }
}

// --- Wire format shared with src/v2/wire.ts --------------------------------
String _encode(List<int> b) => base64Url.encode(b).replaceAll('=', '');
Uint8List _decode(String s) => base64Url.decode(base64Url.normalize(s));
void _wipe(Uint8List b) => b.fillRange(0, b.length, 0);
final _secure = Random.secure();
Uint8List _random(int n) =>
    Uint8List.fromList(List.generate(n, (_) => _secure.nextInt(256)));

/// RFC 8785 for this protocol's strings, integers, lists and maps.
String canonicalJson(Object? v) {
  if (v is List) return '[${v.map(canonicalJson).join(',')}]';
  if (v is Map) {
    final keys = v.keys.cast<String>().toList()..sort();
    return '{${keys.map((k) => '${jsonEncode(k)}:${canonicalJson(v[k])}').join(',')}}';
  }
  if (v is double) throw const FormatException('Unsupported number');
  return jsonEncode(v);
}

Future<Uint8List> _sha256(List<int> b) async =>
    Uint8List.fromList((await Sha256().hash(b)).bytes);
Future<String> _digest(Object v) async =>
    _encode(await _sha256(utf8.encode(canonicalJson(v))));
Future<String> _deviceId(Json d) => _digest([
      'access/v2/device',
      d['kind'],
      d['publicKey'],
      d['agreement'],
      d['credentialId'] ?? '',
    ]);
Json _record(AccessDevice d) => {
      for (final k in ['kind', 'label', 'publicKey', 'agreement']) k: d._json[k]
    };
const _brokerHost = 'handrail-access-access.handrail.prod.handrail-daas.com';
Future<String> _pairingCode(String vaultId, String id) async {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  final c = _decode(await _digest(['access/v2/pairing', vaultId, id]))
      .take(12)
      .map((b) => alphabet[b & 31])
      .join();
  return '${c.substring(0, 4)}-${c.substring(4, 8)}-${c.substring(8)}';
}

Future<SecretKey> _hkdf(List<int> secret, List<int> salt, String purpose) =>
    Hkdf(hmac: Hmac.sha256(), outputLength: 32).deriveKey(
        // Copy: callers wipe their buffer.
        secretKey: SecretKey(List.of(secret)),
        nonce: salt,
        info: utf8.encode('access/v2/$purpose'));
Future<String> _seal(SecretKey key, String context, List<int> value) async =>
    _encode((await AesGcm.with256bits().encrypt(value,
            secretKey: key, aad: utf8.encode('access/v2/$context')))
        .concatenation());
Future<Uint8List> _open(SecretKey key, String context, String box) async =>
    Uint8List.fromList(await AesGcm.with256bits().decrypt(
        SecretBox.fromConcatenation(_decode(box),
            nonceLength: 12, macLength: 16),
        secretKey: key,
        aad: utf8.encode('access/v2/$context')));

Future<SecretKey> _wrapKey(
    Uint8List shared, String ephemeral, String agreement) async {
  final salt = await _sha256([..._decode(ephemeral), ..._decode(agreement)]);
  final key = await _hkdf(shared, salt, 'wrap');
  _wipe(shared);
  return key;
}

String _itemContext(String vaultId, Json i) =>
    '$vaultId/item/${i['item']}/${i['version']}/${i['sensitivity']}';
Future<Json> _sealItem(String vaultId, Uint8List root, ItemInput i) async {
  final meta = <String, dynamic>{
    'item': i.item,
    'version': i.version,
    'sensitivity': i.sensitivity.name,
    'label': i.label,
  };
  final key = await _hkdf(root, utf8.encode(vaultId), 'item');
  return {
    ...meta,
    'box': await _seal(key, _itemContext(vaultId, meta), i.value)
  };
}

Future<Uint8List> _openItem(
        String vaultId, Uint8List root, Json sealed) async =>
    _open(await _hkdf(root, utf8.encode(vaultId), 'item'),
        _itemContext(vaultId, sealed), sealed['box'] as String);

final _curve = ECCurve_secp256r1();
BigInt _integer(List<int> b) =>
    b.fold(BigInt.zero, (n, x) => (n << 8) | BigInt.from(x));
Uint8List _bytes32(BigInt n) => Uint8List.fromList(List.generate(
    32, (i) => ((n >> (8 * (31 - i))) & BigInt.from(255)).toInt()));

/// Encrypt the root to a device's public key with a one-use software key.
Future<Json> _wrapRoot(String vaultId, AccessDevice d, Uint8List root) async {
  if (await _deviceId(d._json) != d.id) {
    throw const AccessException(403, 'device_id_mismatch');
  }
  final agreement = d._json['agreement'] as String;
  final raw = _decode(agreement);
  if (raw.length != 65 || raw[0] != 4) {
    throw const AccessException(400, 'invalid_device');
  }
  final x = _curve.curve.fromBigInteger(_integer(raw.sublist(1, 33)));
  final y = _curve.curve.fromBigInteger(_integer(raw.sublist(33)));
  // Reject points off the curve before using them.
  if (y * y != x * x * x + _curve.curve.a! * x + _curve.curve.b!) {
    throw const AccessException(400, 'invalid_device');
  }
  BigInt k;
  do {
    k = _integer(_random(32));
  } while (k == BigInt.zero || k >= _curve.n);
  final peer = _curve.curve.decodePoint(raw)!;
  final ephemeral = _encode((_curve.G * k)!.getEncoded(false));
  final shared = _bytes32((peer * k)!.x!.toBigInteger()!);
  final key = await _wrapKey(shared, ephemeral, agreement);
  return {
    'device': d.id,
    'ephemeral': ephemeral,
    'box': await _seal(key, '$vaultId/root/${d.id}', root),
  };
}
