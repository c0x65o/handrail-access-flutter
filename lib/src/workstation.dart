import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:pointycastle/digests/sha256.dart';

/// Direct TLS from an installed phone to a workstation on a private network.
/// The initial certificate fingerprint comes from the private workstation
/// display. Retain it with the device binding. Subsequent codes may supply a
/// changed LAN address but must never replace the original pin.
class PinnedWorkstation {
  final Uri _origin;
  final String _pin;
  static final _digest = RegExp(r'^[a-zA-Z0-9_-]{43}$');

  PinnedWorkstation(String origin, this._pin) : _origin = Uri.parse(origin) {
    if (_origin.scheme != 'https' ||
        _origin.origin != origin ||
        !_origin.hasPort ||
        _origin.port < 1024 ||
        _origin.port > 65535 ||
        !_private(_origin.host) ||
        !_digest.hasMatch(_pin)) {
      throw const FormatException('Invalid workstation link');
    }
  }

  static bool _private(String host) {
    final ip = InternetAddress.tryParse(host);
    if (ip == null ||
        ip.type != InternetAddressType.IPv4 ||
        ip.address != host) {
      return false;
    }
    final b = ip.rawAddress;
    return b[0] == 10 ||
        (b[0] == 172 && b[1] >= 16 && b[1] < 32) ||
        (b[0] == 192 && b[1] == 168);
  }

  bool _matches(X509Certificate cert) {
    final now = DateTime.now();
    return now.isAfter(cert.startValidity) &&
        now.isBefore(cert.endValidity) &&
        base64Url
                .encode(SHA256Digest().process(cert.der))
                .replaceAll('=', '') ==
            _pin;
  }

  /// No ambient roots, proxies, redirects or socket reuse. Verify the leaf
  /// before returning a connected socket, even if the OS trusts that leaf.
  Future<String> post(String id, String token, Map<String, dynamic> body,
      {required Duration timeout}) async {
    if (!_digest.hasMatch(id) ||
        !_digest.hasMatch(token) ||
        timeout <= Duration.zero) {
      throw const FormatException('Invalid workstation request');
    }
    final target = _origin.resolve('/dual.1/$id');
    final context = SecurityContext(withTrustedRoots: false)
      ..minimumTlsProtocolVersion = TlsProtocolVersion.tls1_3;
    final client = HttpClient()
      ..findProxy = ((_) => 'DIRECT')
      ..autoUncompress = false
      ..connectionFactory = (uri, host, port) async {
        if (uri != target || host != null || port != null) {
          throw const FormatException('Unexpected workstation endpoint');
        }
        final task = await SecureSocket.startConnect(uri.host, uri.port,
            context: context, onBadCertificate: _matches);
        return ConnectionTask.fromSocket<Socket>(task.socket.then((socket) {
          final cert = socket.peerCertificate;
          if (cert == null || !_matches(cert)) {
            socket.destroy();
            throw const FormatException('Workstation certificate changed');
          }
          return socket;
        }), task.cancel);
      };
    Future<String> exchange() async {
      final request = await client.postUrl(target);
      request.followRedirects = false;
      request.persistentConnection = false;
      request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $token');
      request.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
      final payload = utf8.encode(jsonEncode(body));
      request.contentLength = payload.length;
      request.add(payload);
      final response = await request.close();
      if (response.statusCode != HttpStatus.ok) {
        throw const HttpException('Workstation declined the request');
      }
      final bytes = BytesBuilder();
      await for (final part in response.timeout(const Duration(seconds: 30))) {
        if (part.length + bytes.length > 32000000) {
          throw const FormatException('Workstation response too large');
        }
        bytes.add(part);
      }
      return utf8.decode(bytes.takeBytes());
    }

    try {
      return await exchange().timeout(timeout);
    } finally {
      client.close(force: true);
    }
  }
}
