import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:aegis_flutter/application/aegis_app_state.dart';
import 'package:aegis_flutter/core/l10n/app_localizations.dart';
import 'package:aegis_flutter/core/platform/aegis_platform_bridge.dart';
import 'package:aegis_flutter/data/domain_intel.dart';
import 'package:aegis_flutter/data/repositories/backend_api_client.dart';
import 'package:aegis_flutter/data/repositories/local_risk_fusion_repository.dart';
import 'package:aegis_flutter/data/url_hybrid_decision.dart';
import 'package:aegis_flutter/domain/models/security_event.dart';
import 'package:aegis_flutter/domain/repositories/aegis_repositories.dart';
import 'package:aegis_flutter/features/aegis_screens.dart';

class _TestBridge extends UnavailableNativePlatformBridge {
  _TestBridge() : super(platformLabel: 'sec02-test');
}

class _StubUrlBackend extends BackendApiClient {
  _StubUrlBackend(this.handler);

  final Future<UrlInspectionReport?> Function() handler;

  @override
  Future<String?> issueDevSessionToken({
    required String subjectId,
    required String deviceId,
    Duration? timeout,
  }) async =>
      'sec02-token';

  @override
  Future<UrlInspectionReport?> inspectUrl({
    required String bearerToken,
    required String rawUrl,
    bool allowSandboxFetch = false,
    String? correlationId,
    UrlDecisionState? localDecision,
    double? localRiskScore,
    List<String> localIndicators = const <String>[],
    Duration? timeout,
  }) =>
      handler();
}

void main() {
  group('SEC-02 BackendApiClient response parsing isolation', () {
    test('Missing, null, or unrecognized online_status never defaults to checked or SAFE', () {
      final Map<String, dynamic> base = <String, dynamic>{
        'canonical_url': 'https://unknown-link.example/',
        'status': 'BENIGN',
        'decision': 'SAFE',
        'risk_score': 0.05,
        'confidence': 0.95,
        'indicators': <String>['THREAT_INTEL_ALLOWLIST:remote'],
        'provider_statuses': <Map<String, Object?>>[
          <String, Object?>{'provider': 'remote', 'status': 'checked', 'verdict': 'CLEAN'},
        ],
      };

      // 1. Missing online_status
      final Map<String, dynamic> missingOnline = Map<String, dynamic>.from(base);
      final UrlInspectionReport? rMissing =
          BackendApiClient.parseUrlInspectionPayload(missingOnline);
      expect(rMissing, isNotNull);
      expect(rMissing!.onlineStatus, OnlineInspectionStatus.unavailable);
      expect(rMissing.decision, UrlDecisionState.unknown);
      expect(rMissing.status, EventStatus.unknown);

      // 2. online_status = null
      final UrlInspectionReport? rNull =
          BackendApiClient.parseUrlInspectionPayload(<String, dynamic>{
        ...base,
        'online_status': null,
      });
      expect(rNull!.onlineStatus, OnlineInspectionStatus.unavailable);
      expect(rNull.decision, UrlDecisionState.unknown);
      expect(rNull.status, EventStatus.unknown);

      // 3. Unrecognized online_status
      final UrlInspectionReport? rUnknownStatus =
          BackendApiClient.parseUrlInspectionPayload(<String, dynamic>{
        ...base,
        'online_status': 'weird_unrecognized_status',
      });
      expect(rUnknownStatus!.onlineStatus, OnlineInspectionStatus.unavailable);
      expect(rUnknownStatus.decision, UrlDecisionState.unknown);
      expect(rUnknownStatus.status, EventStatus.unknown);
    });

    test('Empty indicators without explicit CLEAN verification never produces SAFE', () {
      final UrlInspectionReport? parsed =
          BackendApiClient.parseUrlInspectionPayload(<String, dynamic>{
        'canonical_url': 'https://no-evidence.example/',
        'status': 'BENIGN',
        'decision': 'SAFE',
        'online_status': 'checked',
        'risk_score': 0.04,
        'indicators': <String>[],
        'provider_statuses': <Map<String, Object?>>[],
      });
      expect(parsed, isNotNull);
      expect(parsed!.decision, UrlDecisionState.unknown);
      expect(parsed.status, EventStatus.unknown);
      expect(parsed.onlineStatus, OnlineInspectionStatus.inconclusive);
    });

    test('Contradictory SAFE with unavailable/inconclusive/malicious/incomplete downgraded safely', () {
      for (final String st in <String>['unavailable', 'inconclusive', 'not_checked']) {
        final UrlInspectionReport? res =
            BackendApiClient.parseUrlInspectionPayload(<String, dynamic>{
          'canonical_url': 'https://contra.example/',
          'status': 'BENIGN',
          'decision': 'SAFE',
          'online_status': st,
          'indicators': <String>['THREAT_INTEL_ALLOWLIST:remote'],
        });
        expect(res!.decision, UrlDecisionState.unknown, reason: 'online_status=$st');
        expect(res.status, EventStatus.unknown, reason: 'online_status=$st');
      }

      // Contradictory status=MALICIOUS + decision=SAFE
      final UrlInspectionReport? mal =
          BackendApiClient.parseUrlInspectionPayload(<String, dynamic>{
        'canonical_url': 'https://mal-contra.example/',
        'status': 'MALICIOUS',
        'decision': 'SAFE',
        'online_status': 'checked',
        'indicators': <String>[],
      });
      expect(mal!.decision, UrlDecisionState.malicious);

      // Partial failure in provider_statuses alongside CLEAN provider -> UNKNOWN
      final UrlInspectionReport? partial =
          BackendApiClient.parseUrlInspectionPayload(<String, dynamic>{
        'canonical_url': 'https://partial-contra.example/',
        'status': 'BENIGN',
        'decision': 'SAFE',
        'online_status': 'checked',
        'indicators': <String>['THREAT_INTEL_ALLOWLIST:p1'],
        'provider_statuses': <Map<String, Object?>>[
          <String, Object?>{'provider': 'p1', 'status': 'checked', 'verdict': 'CLEAN'},
          <String, Object?>{'provider': 'p2', 'status': 'unavailable', 'verdict': 'LOOKUP_FAILED'},
        ],
      });
      expect(partial!.decision, UrlDecisionState.unknown);
      expect(partial.status, EventStatus.unknown);
    });

    test('Explicit CLEAN verification evidence with empty adverse indicators yields SAFE', () {
      final UrlInspectionReport? clean =
          BackendApiClient.parseUrlInspectionPayload(<String, dynamic>{
        'canonical_url': 'https://verified.example/',
        'status': 'BENIGN',
        'decision': 'SAFE',
        'online_status': 'checked',
        'risk_score': 0.03,
        'confidence': 0.94,
        'indicators': <String>[],
        'provider_statuses': <Map<String, Object?>>[
          <String, Object?>{'provider': 'verified_remote', 'status': 'checked', 'verdict': 'CLEAN'},
        ],
      });
      expect(clean!.decision, UrlDecisionState.safe);
      expect(clean.status, EventStatus.benign);
      expect(clean.onlineStatus, OnlineInspectionStatus.checked);
    });
  });

  group('SEC-02 AegisAppState onlineAllowlistClean & fusion enforcement', () {
    test('Empty online indicators without CLEAN provider cannot promote UNKNOWN -> SAFE', () async {
      final AegisAppState state = AegisAppState(
        fusionRepository: LocalRiskFusionRepository(),
        platformBridge: _TestBridge(),
        backendApiClient: _StubUrlBackend(
          () async => const UrlInspectionReport(
            canonicalUrl: 'https://empty-cloud.example/page',
            status: EventStatus.benign,
            decision: UrlDecisionState.safe,
            onlineDecision: UrlDecisionState.safe,
            onlineStatus: OnlineInspectionStatus.checked,
            riskScore: 0.05,
            confidence: 0.90,
            indicators: <String>[],
            providerStatuses: <Map<String, Object?>>[],
            redirectChain: <String>['https://empty-cloud.example/page'],
            explanation: 'Spoofed empty response',
          ),
        ),
      )..cloudAnalysisConsent = true;

      final UrlInspectionReport rep =
          await state.inspectUrlLocally('https://empty-cloud.example/page');
      expect(rep.decision, UrlDecisionState.unknown);
      expect(rep.status, EventStatus.unknown);
      expect(rep.riskTier, UrlRiskTier.unknown);
      expect(rep.onlineStatus, OnlineInspectionStatus.inconclusive);
    });

    test('Valid offline local allowlist stays SAFE, while local SAFE + online UNKNOWN/unavailable yields UNKNOWN', () async {
      final LocalDomainIntelligence allowlistIntel = LocalDomainIntelligence(
        allowlistedCleanDomains: <String>{'wikipedia.org'},
      );

      // Offline / no cloud consent -> local allowlist SAFE preserved
      final AegisAppState offlineState = AegisAppState(
        fusionRepository: LocalRiskFusionRepository(),
        platformBridge: _TestBridge(),
        domainIntel: allowlistIntel,
      )..cloudAnalysisConsent = false;

      final UrlInspectionReport offRep =
          await offlineState.inspectUrlLocally('https://wikipedia.org/wiki/Home');
      expect(offRep.decision, UrlDecisionState.safe);
      expect(offRep.localDecision, UrlDecisionState.safe);
      expect(offRep.onlineStatus, OnlineInspectionStatus.notChecked);

      // Online check fails / returns inconclusive -> local SAFE does NOT overwrite online UNKNOWN
      final AegisAppState onlineUnavailState = AegisAppState(
        fusionRepository: LocalRiskFusionRepository(),
        platformBridge: _TestBridge(),
        domainIntel: allowlistIntel,
        backendApiClient: _StubUrlBackend(() async => throw TimeoutException('timeout')),
      )..cloudAnalysisConsent = true;

      final UrlInspectionReport failRep =
          await onlineUnavailState.inspectUrlLocally('https://wikipedia.org/wiki/Home');
      expect(failRep.localDecision, UrlDecisionState.safe);
      expect(failRep.onlineStatus, OnlineInspectionStatus.unavailable);
      expect(failRep.decision, UrlDecisionState.unknown);
      expect(failRep.status, EventStatus.unknown);

      // Direct engine check: local SAFE + online INCONCLUSIVE -> UNKNOWN
      final HybridUrlFusionOutcome fused = HybridUrlRiskDecisionEngine.decide(
        local: const LocalUrlEvidence(
          decision: UrlDecisionState.safe,
          riskScore: 0.05,
          confidence: 0.90,
          indicators: <String>['THREAT_INTEL_ALLOWLIST:local'],
          allowlistVerified: true,
        ),
        online: const OnlineUrlEvidence(
          status: OnlineInspectionStatus.inconclusive,
          decision: UrlDecisionState.unknown,
        ),
      );
      expect(fused.localDecision, UrlDecisionState.safe);
      expect(fused.onlineDecision, UrlDecisionState.unknown);
      expect(fused.decision, UrlDecisionState.unknown);
      expect(fused.riskTier, UrlRiskTier.unknown);
    });

    test('Explicit remote CLEAN provider promotes UNKNOWN -> SAFE', () async {
      final AegisAppState state = AegisAppState(
        fusionRepository: LocalRiskFusionRepository(),
        platformBridge: _TestBridge(),
        backendApiClient: _StubUrlBackend(
          () async => const UrlInspectionReport(
            canonicalUrl: 'https://verified-remote.example/',
            status: EventStatus.benign,
            decision: UrlDecisionState.safe,
            onlineDecision: UrlDecisionState.safe,
            onlineStatus: OnlineInspectionStatus.checked,
            riskScore: 0.04,
            confidence: 0.93,
            indicators: <String>[],
            providerStatuses: <Map<String, Object?>>[
              <String, Object?>{'provider': 'remote', 'status': 'checked', 'verdict': 'CLEAN'},
            ],
            redirectChain: <String>['https://verified-remote.example/'],
            explanation: 'Explicitly verified clean.',
            reasonCode: 'URL_HYBRID_ALLOWLIST_SAFE',
          ),
        ),
      )..cloudAnalysisConsent = true;

      final UrlInspectionReport rep =
          await state.inspectUrlLocally('https://verified-remote.example/');
      expect(rep.decision, UrlDecisionState.safe);
      expect(rep.status, EventStatus.benign);
      expect(rep.onlineStatus, OnlineInspectionStatus.checked);
    });
  });

  group('SEC-02 Flutter UI distinct UNKNOWN vs SAFE styling', () {
    testWidgets('UNKNOWN or pending/unavailable verification never renders SAFE label or green icon', (
      WidgetTester tester,
    ) async {
      final AegisAppState state = AegisAppState(
        fusionRepository: LocalRiskFusionRepository(),
        platformBridge: _TestBridge(),
        domainIntel: LocalDomainIntelligence(
          allowlistedCleanDomains: <String>{'wikipedia.org'},
        ),
        locale: AegisLocale.en,
      );

      // Even if a report has onlineStatus=unavailable, UI never shows green verified icon or SAFE
      state.pendingConfirmationReport = const UrlInspectionReport(
        canonicalUrl: 'https://en.wikipedia.org/wiki/Home',
        status: EventStatus.unknown,
        decision: UrlDecisionState.unknown,
        localDecision: UrlDecisionState.safe,
        onlineDecision: null,
        onlineStatus: OnlineInspectionStatus.unavailable,
        isOnlineInspectionInProgress: false,
        localInspectionComplete: true,
        riskTier: UrlRiskTier.unknown,
        riskScore: 0.08,
        indicators: <String>['ONLINE_INSPECTION_UNAVAILABLE'],
        redirectChain: <String>['https://en.wikipedia.org/wiki/Home'],
        explanation: 'Online unavailable',
        reasonCode: 'URL_ONLINE_UNAVAILABLE_UNKNOWN',
      );

      await tester.pumpWidget(
        MaterialApp(
          home: UrlConfirmationScreen(state: state, onResolved: () {}),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.textContaining('Final Decision: UNKNOWN'), findsOneWidget);
      expect(find.textContaining('Final Decision: SAFE'), findsNothing);
      expect(find.textContaining('Local inspection completed (SAFE)'), findsOneWidget);
      expect(find.textContaining('Online Status: Online inspection unavailable'), findsOneWidget);
      expect(find.textContaining('Inspection incomplete'), findsOneWidget);
      expect(find.byIcon(Icons.verified_user_outlined), findsNothing);
      expect(find.byIcon(Icons.help_outline), findsOneWidget);
    });
  });
}
