import 'dart:io';
import 'dart:convert';
import 'package:flutter_test/flutter_test.dart';
import 'package:cryptography/cryptography.dart';
import 'package:handrail_access/handrail_access.dart';

void main() {
  final token = 'a' * 43;
  test('only exact private IPv4 TLS origins and fingerprints', () {
    for (final origin in [
      'http://10.0.0.1:8443',
      'https://example.org:8443',
      'https://127.0.0.1:8443',
      'https://172.32.0.1:8443',
      'https://10.0.0.1',
      'https://10.0.0.1:8443/path',
      'https://10.0.0.1:8443?secret'
    ]) {
      expect(() => PinnedWorkstation(origin, token), throwsFormatException);
    }
    expect(() => PinnedWorkstation('https://192.168.1.2:8443', ''),
        throwsFormatException);
  });
  test('private TLS verifies the leaf before writing and rejects redirects',
      () async {
    final dir = await Directory.systemTemp.createTemp();
    addTearDown(() => dir.delete(recursive: true));
    final addr = (await NetworkInterface.list(type: InternetAddressType.IPv4))
        .expand((n) => n.addresses)
        .firstWhere((ip) {
      try {
        PinnedWorkstation('https://${ip.address}:8443', token);
        return true;
      } catch (_) {
        return false;
      }
    });
    Future<void> openssl(List<String> args) async {
      final r = await Process.run('openssl', args, workingDirectory: dir.path);
      expect(r.exitCode, 0, reason: r.stderr.toString());
    }

    await openssl([
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      'key',
      '-out',
      'cert',
      '-days',
      '1',
      '-subj',
      '/CN=local'
    ]);
    await openssl(['x509', '-in', 'cert', '-outform', 'DER', '-out', 'der']);
    final pin = base64Url
        .encode(
            (await Sha256().hash(await File('${dir.path}/der').readAsBytes()))
                .bytes)
        .replaceAll('=', '');
    final tls = SecurityContext()
      ..useCertificateChain('${dir.path}/cert')
      ..usePrivateKey('${dir.path}/key');
    final server = await HttpServer.bindSecure(addr, 0, tls);
    addTearDown(() => server.close(force: true));
    var requests = 0, redirect = false;
    server.listen((request) async {
      requests++;
      expect(request.headers.value('Authorization'), 'Bearer $token');
      expect(await utf8.decoder.bind(request).join(), '{"step":"timing"}');
      if (redirect) {
        request.response.statusCode = 307;
        request.response.headers.set('Location', 'https://example.org/');
      } else {
        request.response.write('{"ok":true}');
      }
      await request.response.close();
    }, onError: (Object _) {});
    Future<String> send(String digest) =>
        PinnedWorkstation('https://${addr.address}:${server.port}', digest)
            .post('b' * 43, token, {'step': 'timing'},
                timeout: const Duration(seconds: 4));
    await expectLater(send(token), throwsA(isA<HandshakeException>()));
    expect(requests, 0);
    expect(await send(pin), '{"ok":true}');
    redirect = true;
    await expectLater(send(pin), throwsA(isA<HttpException>()));
    expect(requests, 2);
  });
}
