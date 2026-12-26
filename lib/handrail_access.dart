import 'dart:convert';
import 'dart:io';
import 'package:flutter/services.dart';
import 'package:cryptography/cryptography.dart';

import 'src/vault.dart' show AccessException, hardwareChannel;

export 'src/vault.dart' hide canonicalJson, Json, hardwareChannel;
export 'src/workstation.dart' show PinnedWorkstation;

String _encode(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');
Uint8List _decode(String data) => base64Url.decode(base64Url.normalize(data));
Future<Uint8List> _hash(Object data) async => Uint8List.fromList(
    (await Sha256().hash(utf8.encode(jsonEncode(data)))).bytes);

/// v1 project access. New apps should use [AccessVault].
///
/// Each alias identifies two persistent, device-bound P-256 keys.
/// Choose a fresh alias after losing or invalidating a biometric credential.
class HandrailAccess {
  static const _host = 'handrail-access-access.handrail.prod.handrail-daas.com';
  final String project;
  final String alias;
  const HandrailAccess(this.project, this.alias);

  /// Checks the Android 12 runtime gate or iOS biometric availability.
  /// This does not enroll a key or certify owner-v3 hardware support.
  static Future<bool> supported() async {
    try {
      return await hardwareChannel.invokeMethod<bool>('supported') ?? false;
    } on AccessException catch (error) {
      if (error.code == 'unsupported_android') return false;
      rethrow;
    }
  }

  Future<Map<String, String>> enroll() async {
    final result = (await hardwareChannel
        .invokeMapMethod<String, Uint8List>('enroll', {'alias': alias}))!;
    final signing = _encode(result['publicKey']!);
    final agreement = _encode(result['agreement']!);
    return {
      'publicKey': signing,
      'agreement': agreement,
      'id': _encode(await _hash([signing, agreement]))
    };
  }

  Future<Uint8List> _hardware(
          String method, Uint8List input, String reason) async =>
      (await hardwareChannel.invokeMethod<Uint8List>(
          method, {'alias': alias, 'input': input, 'reason': reason}))!;

  /// Return this proof to the trusted master workstation over the pairing channel.
  Future<String> approveEnrollment(String challenge) async {
    final bytes = _decode(challenge);
    if (bytes.length != 32) throw const FormatException('Invalid challenge');
    return _encode(
        await _hardware('sign', bytes, 'Enroll this key for $project'));
  }

  Future<Map<String, dynamic>> _post(
      String path, Map<String, dynamic> body) async {
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 10);
    try {
      final request = await client.postUrl(Uri.https(_host, '/v1/$path'));
      request.followRedirects = false;
      request.headers.set('Content-Type', 'application/json');
      request.write(jsonEncode(body));
      final response =
          await request.close().timeout(const Duration(seconds: 30));
      if (response.statusCode != 200)
        throw const HttpException('Access denied');
      return jsonDecode(await utf8.decoder.bind(response).join())
          as Map<String, dynamic>;
    } finally {
      client.close(force: true);
    }
  }

  Future<Map<String, dynamic>> _execute(
      Map<String, dynamic> action, String reason) async {
    final id = (await enroll())['id']!;
    final nonce = (await _post('challenge', {}))['nonce'];
    // The wire format uses lexicographically sorted ASCII field names.
    final sorted = Map.fromEntries(
        action.entries.toList()..sort((a, b) => a.key.compareTo(b.key)));
    final msg = await _hash(['access/v1', project, nonce, id, sorted]);
    final signature = await _hardware('sign', msg, reason);
    return _post('execute', {
      'actor': id,
      'project': project,
      'nonce': nonce,
      'action': sorted,
      'proofs': [
        {'signature': _encode(signature)}
      ]
    });
  }

  Future<List<int>> _decrypt(SecretKey key, String context, String box) async {
    final raw = _decode(box);
    return AesGcm.with256bits().decrypt(
        SecretBox.fromConcatenation(raw, nonceLength: 12, macLength: 16),
        secretKey: key,
        aad: utf8.encode('access/v1/$context'));
  }

  Future<SecretKey> _root(Map<String, dynamic> output) async {
    final device = output['device'];
    final shared = await _hardware(
        'agree', _decode(device['ephemeral']), 'Unlock $project');
    final key = await Hkdf(hmac: Hmac.sha256(), outputLength: 32).deriveKey(
        secretKey: SecretKey(shared),
        nonce: _decode(device['id']),
        info: utf8.encode('access/mobile/v1'));
    shared.fillRange(0, shared.length, 0);
    final context = '$project/root/${device["id"]}';
    return SecretKey(await _decrypt(key, context, device['wrap']));
  }

  Future<List<int>> unseal(String item) async {
    final output = (await _execute(
        {'op': 'read', 'item': item}, 'Read $project/$item'))['output'];
    return _decrypt(await _root(output), '$project/item/$item', output['box']);
  }

  Future<String> put(String item, List<int> value) async {
    final root = await _root(
        (await _execute({'op': 'unlock'}, 'Unlock $project'))['output']);
    final sealed = await AesGcm.with256bits().encrypt(value,
        secretKey: root, aad: utf8.encode('access/v1/$project/item/$item'));
    return (await _execute(
        {'op': 'put', 'item': item, 'box': _encode(sealed.concatenation())},
        'Create $project/$item'))['head'];
  }

  Future<String> grant(String item, String audience, {int seconds = 60}) async {
    final value = await unseal(item);
    final cipher = AesGcm.with256bits();
    final key = await cipher.newSecretKey();
    final secret = _encode(await key.extractBytes());
    final sealed = await cipher.encrypt(value,
        secretKey: key,
        aad: utf8.encode('access/v1/$project/grant/$item/$audience'));
    await _execute({
      'op': 'grant',
      'audience': audience,
      'item': item,
      'seconds': seconds,
      'box': _encode(sealed.concatenation()),
      'hash': _encode(await _hash(_encode(await _hash(secret))))
    }, 'Allow $audience to read $item for ${seconds}s');
    return secret;
  }
}
