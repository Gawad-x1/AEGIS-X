@TestOn('vm')
library;

import 'dart:io';

import 'package:aegis_flutter/data/url_normalizer.dart';
import 'package:aegis_flutter/data/url_redirect_resolver.dart';
import 'package:aegis_flutter/data/url_redirect_resolver_io.dart';
import 'package:flutter_test/flutter_test.dart';

class _ControlledIpPolicy {
  _ControlledIpPolicy(this.allowedSimPublicIps);

  final Set<String> allowedSimPublicIps;

  String? call(String rawIp) {
    final String clean = rawIp.replaceAll('[', '').replaceAll(']', '');
    if (allowedSimPublicIps.contains(clean)) {
      return null;
    }
    return AegisUrlNormalizer.validateIpAddressForSsrf(rawIp);
  }
}

class _RecordedHttpHit {
  const _RecordedHttpHit({
    required this.method,
    required this.path,
    required this.hostHeader,
    required this.localAddress,
    required this.localPort,
  });

  final String method;
  final String path;
  final String? hostHeader;
  final String localAddress;
  final int? localPort;
}

Future<({HttpServer server, List<_RecordedHttpHit> hits})> _startTrapOrPubServer(
  String bindIp, {
  int statusCode = HttpStatus.ok,
  String? locationHeader,
}) async {
  final HttpServer server = await HttpServer.bind(InternetAddress(bindIp), 0);
  final List<_RecordedHttpHit> hits = <_RecordedHttpHit>[];
  server.listen((HttpRequest req) async {
    hits.add(
      _RecordedHttpHit(
        method: req.method,
        path: req.uri.path,
        hostHeader: req.headers.value(HttpHeaders.hostHeader),
        localAddress: server.address.address,
        localPort: req.connectionInfo?.localPort,
      ),
    );
    req.response.statusCode = statusCode;
    if (locationHeader != null) {
      req.response.headers.set(HttpHeaders.locationHeader, locationHeader);
    }
    req.response.headers.contentType = ContentType.html;
    req.response.write('<html><title>OK</title></html>');
    await req.response.close();
  });
  return (server: server, hits: hits);
}

({String? certPath, String? keyPath}) _generateEphemeralSanCert(
  Directory dir,
  String sanHost,
) {
  final String pyScript = '''
import datetime, pathlib, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

out_dir = pathlib.Path(sys.argv[1])
host = sys.argv[2]
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (
    x509.CertificateBuilder()
    .subject_name(name)
    .issuer_name(name)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - datetime.timedelta(minutes=5))
    .not_valid_after(now + datetime.timedelta(days=1))
    .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
    .sign(key, hashes.SHA256())
)
cert_p = out_dir / f"{host}.crt.pem"
key_p = out_dir / f"{host}.key.pem"
cert_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
key_p.write_bytes(
    key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
)
''';
  for (final String exe in <String>[
    r'C:\Python314\python.exe',
    'python3',
    'python',
  ]) {
    try {
      final ProcessResult res = Process.runSync(
        exe,
        <String>['-c', pyScript, dir.path, sanHost],
      );
      if (res.exitCode == 0) {
        return (
          certPath: '${dir.path}${Platform.pathSeparator}$sanHost.crt.pem',
          keyPath: '${dir.path}${Platform.pathSeparator}$sanHost.key.pem',
        );
      }
    } catch (_) {
      // Try next Python binary candidate.
    }
  }
  return (certPath: null, keyPath: null);
}

void main() {
  group('SEC-01 Dart IO DNS Rebinding & Socket Pinning', () {
    test(
      'DNS resolves once per hop and pins TCP socket to validated IP (trap 127.0.0.1 untouched)',
      () async {
        final trap = await _startTrapOrPubServer('127.0.0.1');
        final pub = await _startTrapOrPubServer('127.0.0.2');
        try {
          int lookupCount = 0;
          final List<String> dnsCalls = <String>[];
          final List<(String, int)> socketTargets = <(String, int)>[];
          final List<String> verifiedPeerIps = <String>[];

          final UrlRedirectOutcome outcome = await resolveRedirectsPinnedIo(
            Uri.parse('http://rebind-dart.example:${pub.server.port}/check'),
            dnsLookup: (String host) async {
              dnsCalls.add(host);
              lookupCount++;
              if (lookupCount == 1) {
                return <InternetAddress>[InternetAddress('127.0.0.2')];
              }
              if (lookupCount == 2) {
                return <InternetAddress>[InternetAddress('127.0.0.1')];
              }
              return <InternetAddress>[InternetAddress('169.254.169.254')];
            },
            ipValidator: _ControlledIpPolicy(<String>{'127.0.0.2'}).call,
            socketConnector: (InternetAddress pinned, int port) async {
              socketTargets.add((pinned.address, port));
              final ConnectionTask<Socket> task =
                  await Socket.startConnect(pinned, port);
              return ConnectionTask.fromSocket<Socket>(
                task.socket.then((Socket s) {
                  verifiedPeerIps.add(s.remoteAddress.address);
                  return s;
                }),
                task.cancel,
              );
            },
          );

          expect(outcome.complete, isTrue);
          expect(outcome.ssrfBlocked, isFalse);
          expect(dnsCalls, <String>['rebind-dart.example']);
          expect(socketTargets, <(String, int)>[('127.0.0.2', pub.server.port)]);
          expect(verifiedPeerIps, <String>['127.0.0.2']);
          expect(trap.hits, isEmpty);
          expect(pub.hits.length, 1);
          expect(pub.hits.first.localAddress, '127.0.0.2');
          expect(pub.hits.first.localPort, pub.server.port);
          expect(
            pub.hits.first.hostHeader,
            'rebind-dart.example:${pub.server.port}',
          );
        } finally {
          await trap.server.close(force: true);
          await pub.server.close(force: true);
        }
      },
    );

    test(
      'Default unmodified SSRF validator pins first public IP and never uses rebound 127.0.0.1',
      () async {
        final trap = await _startTrapOrPubServer('127.0.0.1');
        try {
          int lookupCount = 0;
          final List<String> dnsCalls = <String>[];
          final List<(String, int)> connectTargets = <(String, int)>[];

          final UrlRedirectOutcome outcome = await resolveRedirectsPinnedIo(
            Uri.parse('http://rebind-default.example:${trap.server.port}/hop'),
            dnsLookup: (String host) async {
              dnsCalls.add(host);
              lookupCount++;
              return lookupCount == 1
                  ? <InternetAddress>[InternetAddress('93.184.216.34')]
                  : <InternetAddress>[InternetAddress('127.0.0.1')];
            },
            socketConnector: (InternetAddress pinned, int port) async {
              connectTargets.add((pinned.address, port));
              throw const SocketException('Simulated offline peer');
            },
          );

          expect(dnsCalls, <String>['rebind-default.example']);
          expect(connectTargets, <(String, int)>[
            ('93.184.216.34', trap.server.port),
          ]);
          expect(trap.hits, isEmpty);
          expect(outcome.complete, isFalse);
        } finally {
          await trap.server.close(force: true);
        }
      },
    );

    test(
      'Connected peer IP mismatch fails closed before sending HTTP bytes',
      () async {
        final trap = await _startTrapOrPubServer('127.0.0.1');
        try {
          final UrlRedirectOutcome outcome = await resolveRedirectsPinnedIo(
            Uri.parse('http://spoof-peer.example:${trap.server.port}/'),
            dnsLookup: (String host) async => <InternetAddress>[
              InternetAddress('93.184.216.34'),
            ],
            // Dishonest connector connects to 127.0.0.1 despite pinnedAddr=93.184.216.34.
            socketConnector: (InternetAddress _, int port) =>
                Socket.startConnect(InternetAddress('127.0.0.1'), port),
          );

          expect(outcome.complete, isFalse);
          expect(outcome.ssrfBlocked, isTrue);
          // Rejected immediately on socket connect; zero HTTP requests reach trap!
          expect(trap.hits, isEmpty);
        } finally {
          await trap.server.close(force: true);
        }
      },
    );

    test(
      'Per-hop redirects block private IPv4, IPv6, metadata, and rebound redirect hops',
      () async {
        final trap = await _startTrapOrPubServer('127.0.0.1');
        final List<String> forbiddenTargets = <String>[
          'http://127.0.0.1:${trap.server.port}/admin',
          'http://169.254.169.254/latest/meta-data/',
          'http://[::1]:80/internal',
          'http://[fc00::1]/internal',
          'http://[fd00:ec2::254]/latest/meta-data/',
          'http://hop2-rebind.example/secret',
        ];

        try {
          for (final String target in forbiddenTargets) {
            final hop1 = await _startTrapOrPubServer(
              '127.0.0.2',
              statusCode: HttpStatus.found,
              locationHeader: target,
            );
            try {
              final UrlRedirectOutcome outcome = await resolveRedirectsPinnedIo(
                Uri.parse(
                  'http://hop1-public.example:${hop1.server.port}/redir',
                ),
                dnsLookup: (String host) async {
                  if (host == 'hop1-public.example') {
                    return <InternetAddress>[InternetAddress('127.0.0.2')];
                  }
                  if (host == 'hop2-rebind.example') {
                    return <InternetAddress>[InternetAddress('127.0.0.1')];
                  }
                  return <InternetAddress>[];
                },
                ipValidator: _ControlledIpPolicy(<String>{'127.0.0.2'}).call,
              );

              expect(
                outcome.ssrfBlocked,
                isTrue,
                reason: 'Expected SSRF block for redirect target $target',
              );
              expect(outcome.complete, isFalse);
              expect(trap.hits, isEmpty);
            } finally {
              await hop1.server.close(force: true);
            }
          }
        } finally {
          await trap.server.close(force: true);
        }
      },
    );

    test(
      'Mixed public + private DNS answer is rejected before socket connection',
      () async {
        int socketAttempts = 0;
        final UrlRedirectOutcome outcome = await resolveRedirectsPinnedIo(
          Uri.parse('https://mixed-dns.example/login'),
          dnsLookup: (_) async => <InternetAddress>[
            InternetAddress('93.184.216.34'),
            InternetAddress('127.0.0.1'),
          ],
          socketConnector: (InternetAddress addr, int port) {
            socketAttempts++;
            return Socket.startConnect(addr, port);
          },
        );

        expect(outcome.ssrfBlocked, isTrue);
        expect(outcome.ssrfReason, 'LOOPBACK_IP');
        expect(outcome.complete, isFalse);
        expect(socketAttempts, 0);
      },
    );

    test(
      'HTTPS TLS SNI & X.509 hostname verification work over IP-pinned socket and reject mismatched SAN',
      () async {
        final Directory tmpDir =
            Directory.systemTemp.createTempSync('aegis_sec01_tls_');
        HttpServer? goodHttps;
        HttpServer? wrongHttps;
        try {
          final goodCert = _generateEphemeralSanCert(tmpDir, 'pin-tls.example');
          final wrongCert =
              _generateEphemeralSanCert(tmpDir, 'wrong-san.example');
          if (goodCert.certPath == null || wrongCert.certPath == null) {
            fail('TLS test cert generator unavailable in test environment.');
          }

          final SecurityContext goodSrvCtx = SecurityContext()
            ..useCertificateChain(goodCert.certPath!)
            ..usePrivateKey(goodCert.keyPath!);
          goodHttps = await HttpServer.bindSecure(
            InternetAddress('127.0.0.2'),
            0,
            goodSrvCtx,
          );
          final List<({String? host, String localAddress, int? localPort})> tlsHits =
              <({String? host, String localAddress, int? localPort})>[];
          goodHttps.listen((HttpRequest req) async {
            tlsHits.add((
              host: req.headers.value(HttpHeaders.hostHeader),
              localAddress: goodHttps!.address.address,
              localPort: req.connectionInfo?.localPort,
            ));
            req.response.statusCode = HttpStatus.ok;
            await req.response.close();
          });

          final SecurityContext wrongSrvCtx = SecurityContext()
            ..useCertificateChain(wrongCert.certPath!)
            ..usePrivateKey(wrongCert.keyPath!);
          wrongHttps = await HttpServer.bindSecure(
            InternetAddress('127.0.0.2'),
            0,
            wrongSrvCtx,
          );
          wrongHttps.listen((HttpRequest req) async {
            req.response.statusCode = HttpStatus.ok;
            await req.response.close();
          });

          final SecurityContext clientTrustedGood =
              SecurityContext(withTrustedRoots: false)
                ..setTrustedCertificates(goodCert.certPath!);

          // Valid cert matching original domain succeeds while socket connects to 127.0.0.2
          final List<String> tlsVerifiedPeerIps = <String>[];
          final UrlRedirectOutcome goodOut = await resolveRedirectsPinnedIo(
            Uri.parse('https://pin-tls.example:${goodHttps.port}/ok'),
            dnsLookup: (_) async => <InternetAddress>[
              InternetAddress('127.0.0.2'),
            ],
            ipValidator: _ControlledIpPolicy(<String>{'127.0.0.2'}).call,
            securityContext: clientTrustedGood,
            socketConnector: (InternetAddress pinned, int port) async {
              final ConnectionTask<Socket> task =
                  await Socket.startConnect(pinned, port);
              return ConnectionTask.fromSocket<Socket>(
                task.socket.then((Socket s) {
                  tlsVerifiedPeerIps.add(s.remoteAddress.address);
                  return s;
                }),
                task.cancel,
              );
            },
          );
          expect(goodOut.complete, isTrue);
          expect(goodOut.ssrfBlocked, isFalse);
          expect(tlsVerifiedPeerIps, <String>['127.0.0.2']);
          expect(tlsHits.length, 1);
          expect(tlsHits.first.host, 'pin-tls.example:${goodHttps.port}');
          expect(tlsHits.first.localAddress, '127.0.0.2');
          expect(tlsHits.first.localPort, goodHttps.port);

          // Wrong cert SAN MUST fail TLS verification (hostname check not disabled)
          final SecurityContext clientTrustedWrong =
              SecurityContext(withTrustedRoots: false)
                ..setTrustedCertificates(wrongCert.certPath!);
          final UrlRedirectOutcome badOut = await resolveRedirectsPinnedIo(
            Uri.parse('https://pin-tls.example:${wrongHttps.port}/bad'),
            dnsLookup: (_) async => <InternetAddress>[
              InternetAddress('127.0.0.2'),
            ],
            ipValidator: _ControlledIpPolicy(<String>{'127.0.0.2'}).call,
            securityContext: clientTrustedWrong,
          );
          expect(badOut.complete, isFalse);
          expect(badOut.errorCode, 'REDIRECT_FETCH_INCOMPLETE');
        } finally {
          await goodHttps?.close(force: true);
          await wrongHttps?.close(force: true);
          if (tmpDir.existsSync()) {
            tmpDir.deleteSync(recursive: true);
          }
        }
      },
    );
  });
}
