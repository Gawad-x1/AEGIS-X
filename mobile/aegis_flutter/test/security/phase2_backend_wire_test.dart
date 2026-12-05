import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

import 'package:aegis_flutter/application/aegis_app_state.dart';
import 'package:aegis_flutter/core/platform/aegis_platform_bridge.dart';
import 'package:aegis_flutter/data/repositories/backend_api_client.dart';
import 'package:aegis_flutter/data/repositories/local_risk_fusion_repository.dart';
import 'package:aegis_flutter/domain/models/security_event.dart';
import 'package:aegis_flutter/domain/repositories/aegis_repositories.dart';

void main() {
  test('Enforces consent gates, forwards local evidence & allow_sandbox_fetch, and maps timeouts to UNKNOWN', () async {
    final List<Map<String, Object?>> capturedInspectRequests =
        <Map<String, Object?>>[];
    int authCallCount = 0;
    Duration inspectDelay = Duration.zero;

    final HttpServer server = await HttpServer.bind(
      InternetAddress.loopbackIPv4,
      0,
    );
    server.listen((HttpRequest req) async {
      final String rawBody = await utf8.decoder.bind(req).join();
      if (req.uri.path == '/v1/auth/session') {
        authCallCount++;
        req.response
          ..statusCode = HttpStatus.ok
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'access_token': 'phase2-wire-token',
              'token_type': 'bearer',
              'expires_in_minutes': 30,
            }),
          );
        await req.response.close();
        return;
      }
      if (req.uri.path == '/v1/url/inspect') {
        if (inspectDelay > Duration.zero) {
          await Future<void>.delayed(inspectDelay);
        }
        final Map<String, Object?> decoded =
            jsonDecode(rawBody) as Map<String, Object?>;
        capturedInspectRequests.add(decoded);
        req.response
          ..statusCode = HttpStatus.ok
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode(<String, Object?>{
              'canonical_url': decoded['url'],
              'status': 'UNKNOWN',
              'decision': 'UNKNOWN',
              'risk_score': 0.05,
              'confidence': null,
              'reason_code': 'URL_ONLINE_INCONCLUSIVE_UNKNOWN',
              'online_status': 'inconclusive',
              'inspection_source': 'hybrid_backend',
              'inspected_at_utc': DateTime.now().toUtc().toIso8601String(),
              'indicators': decoded['local_indicators'] ?? <String>[],
              'redirect_chain': <String>[decoded['url']?.toString() ?? ''],
              'provider_statuses': <Map<String, Object?>>[],
              'redirect_loop_detected': false,
              'cache_hit': false,
              'explanation': 'No definitive verdict.',
              'auto_open_permitted': false,
              'recommended_ui_action': 'CONFIRM',
            }),
          );
        await req.response.close();
        return;
      }
      req.response.statusCode = HttpStatus.notFound;
      await req.response.close();
    });

    addTearDown(() async => server.close(force: true));

    final BackendApiClient client = BackendApiClient(
      baseUrl: 'http://127.0.0.1:${server.port}',
      authTimeout: const Duration(seconds: 2),
      urlInspectTimeout: const Duration(seconds: 1),
      deepUrlInspectTimeout: const Duration(seconds: 2),
    );
    final AegisAppState state = AegisAppState(
      fusionRepository: LocalRiskFusionRepository(),
      platformBridge: const UnavailableNativePlatformBridge(platformLabel: 'wire-test'),
      backendApiClient: client,
    );

    // 1. Cloud consent disabled -> zero HTTP requests
    final UrlInspectionReport offlineRep =
        await state.inspectUrlLocally('https://example.com');
    expect(offlineRep.onlineStatus, OnlineInspectionStatus.notChecked);
    expect(offlineRep.decision, UrlDecisionState.unknown);
    expect(authCallCount, 0);
    expect(capturedInspectRequests, isEmpty);

    // 2. Cloud consent enabled, deep consent disabled -> allow_sandbox_fetch=false
    //    even if allowOnlineDeepFetch: true is passed; local evidence is forwarded.
    await state.setCloudAnalysisConsent(true);
    final UrlInspectionReport cloudOnlyRep = await state.inspectUrlLocally(
      'https://paypa1.example.com/signin',
      allowOnlineDeepFetch: true,
    );
    expect(authCallCount, 1);
    expect(capturedInspectRequests.length, 1);
    expect(capturedInspectRequests.last['allow_sandbox_fetch'], isFalse);
    expect(
      capturedInspectRequests.last['local_decision'],
      anyOf('SUSPICIOUS', 'MALICIOUS'),
    );
    expect(capturedInspectRequests.last['local_risk_score'], isA<num>());
    expect(
      capturedInspectRequests.last['local_indicators'],
      contains('BRAND_LOOKALIKE:paypal'),
    );
    expect(
      cloudOnlyRep.decision,
      anyOf(UrlDecisionState.suspicious, UrlDecisionState.malicious),
    );

    // 3. Deep consent enabled -> allow_sandbox_fetch=true propagates
    await state.setDeepUrlInspectionConsent(true);
    await state.inspectUrlLocally('https://example.com');
    expect(capturedInspectRequests.length, 2);
    expect(capturedInspectRequests.last['allow_sandbox_fetch'], isTrue);
    expect(capturedInspectRequests.last['local_decision'], 'UNKNOWN');

    // 4. Inspection timeout (> deepUrlInspectTimeout=2s) -> UNAVAILABLE + UNKNOWN (never SAFE)
    inspectDelay = const Duration(seconds: 3);
    final UrlInspectionReport timedOutRep =
        await state.inspectUrlLocally('https://example.com');
    expect(timedOutRep.onlineStatus, OnlineInspectionStatus.unavailable);
    expect(timedOutRep.decision, UrlDecisionState.unknown);
    expect(timedOutRep.status, EventStatus.unknown);
  });
}
