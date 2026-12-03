import 'package:flutter_test/flutter_test.dart';

import 'package:aegis_flutter/main.dart';

void main() {
  test('MethodChannelNativeBridge.redactDiagnosticMessage masks tokens, URL passwords, and keys', () {
    final String secretToken = <String>['Bearer ', 'eyJhbGci', 'OiJIUzI1', 'NiJ9.payload'].join();
    final String urlCreds = <String>['https://', 'admin:', 'Pass12345', '@internal.local/db'].join();
    final String keyAssign = <String>['api_key=', 'sk_live_', 'secret_987654'].join();
    final String pem = <String>[
      '-----BEGIN ',
      'PRIVATE KEY-----\nMIIBVwIBADANBgk\n-----END ',
      'PRIVATE KEY-----',
    ].join();

    final String redacted = MethodChannelNativeBridge.redactDiagnosticMessage(
      '$secretToken | $urlCreds | $keyAssign | $pem',
    );
    expect(redacted, isNot(contains('payload')));
    expect(redacted, isNot(contains('Pass12345')));
    expect(redacted, isNot(contains('secret_987654')));
    expect(redacted, isNot(contains('MIIBVwIBADANBgk')));
    expect(redacted, contains('Bearer [REDACTED]'));
    expect(redacted, contains('[REDACTED_PRIVATE_KEY]'));
  });
}
