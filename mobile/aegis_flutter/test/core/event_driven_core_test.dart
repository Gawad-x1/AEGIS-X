import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

import 'package:aegis_flutter/application/aegis_app_state.dart';
import 'package:aegis_flutter/core/events/aegis_alert_manager.dart';
import 'package:aegis_flutter/core/events/aegis_clock.dart';
import 'package:aegis_flutter/core/events/aegis_event_bus.dart';
import 'package:aegis_flutter/core/platform/aegis_platform_bridge.dart';
import 'package:aegis_flutter/data/domain_intel.dart';
import 'package:aegis_flutter/data/repositories/local_risk_fusion_repository.dart';
import 'package:aegis_flutter/data/repositories/sliding_window_store.dart';
import 'package:aegis_flutter/data/url_classifier.dart';
import 'package:aegis_flutter/domain/models/fusion_decision.dart';
import 'package:aegis_flutter/domain/models/security_event.dart';
import 'package:aegis_flutter/domain/repositories/aegis_repositories.dart';

class _TestBridge extends UnavailableNativePlatformBridge {
  _TestBridge() : super(platformLabel: 'test');

  final List<String> logs = <String>[];

  @override
  void logDiagnostic(
    String tag,
    String message, {
    bool isError = false,
    Object? error,
    StackTrace? stackTrace,
  }) {
    logs.add('[$tag] $message');
  }
}

List<List<T>> _permutations<T>(List<T> items) {
  if (items.length <= 1) return <List<T>>[List<T>.from(items)];
  final List<List<T>> result = <List<T>>[];
  for (int i = 0; i < items.length; i++) {
    final T head = items[i];
    final List<T> rest = <T>[
      ...items.sublist(0, i),
      ...items.sublist(i + 1),
    ];
    for (final List<T> sub in _permutations(rest)) {
      result.add(<T>[head, ...sub]);
    }
  }
  return result;
}

void main() {
  group('Task 1: AegisEventBus validation, dedupe, and error isolation', () {
    test('Rejects invalid events and isolates subscriber failures', () async {
      final ManualAegisClock clock = ManualAegisClock(
        DateTime.utc(2026, 6, 1, 12, 0, 0),
      );
      final AegisEventBus bus = AegisEventBus(clock: clock);
      final List<String> subAIds = <String>[];
      final List<String> subCIds = <String>[];

      bus.subscribe('sub_a', (SecurityEvent e) async {
        subAIds.add(e.eventId);
      });
      bus.subscribe('broken_b', (SecurityEvent e) async {
        throw StateError('Simulated subscriber crash');
      });
      bus.subscribe('sub_c', (SecurityEvent e) async {
        subCIds.add(e.eventId);
      });

      // Invalid MODEL_UNAVAILABLE event carrying a riskScore must fail canonical construction
      expect(
        () => SecurityEvent(
          eventId: 'bad-unavail-1',
          eventType: EventType.audioAntiSpoof,
          sourceModule: 'aasist_onnx_mobile',
          eventTimeUtc: clock.nowUtc(),
          ingestTimeUtc: clock.nowUtc(),
          riskScore: 0.77,
          modelVersion: '1.0',
          status: EventStatus.modelUnavailable,
          qualityStatus: QualityStatus.ok,
          evidenceReference: 'on-device-onnx',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
        ),
        throwsFormatException,
      );

      // Secret-pattern evidence reference (OTP / private key) must fail canonical construction
      expect(
        () => SecurityEvent(
          eventId: 'bad-secret-1',
          eventType: EventType.urlInspection,
          sourceModule: 'mobile_url_classifier',
          eventTimeUtc: clock.nowUtc(),
          ingestTimeUtc: clock.nowUtc(),
          riskScore: 0.40,
          modelVersion: 'url-1',
          status: EventStatus.suspicious,
          qualityStatus: QualityStatus.notApplicable,
          evidenceReference: 'otp=123456',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
        ),
        throwsFormatException,
      );

      // Valid event dispatches to sub_a and sub_c despite broken_b throwing
      final SecurityEvent valid = SecurityEvent(
        eventId: 'evt-valid-1',
        eventType: EventType.urlInspection,
        sourceModule: 'mobile_url_classifier',
        eventTimeUtc: clock.nowUtc(),
        ingestTimeUtc: clock.nowUtc(),
        confidence: 0.92,
        riskScore: 0.92,
        modelVersion: 'url-1',
        status: EventStatus.malicious,
        qualityStatus: QualityStatus.notApplicable,
        evidenceReference: 'https://phish.example.invalid/login',
        privacyClassification: PrivacyClassification.pseudonymizedRisk,
        correlationId: 'corr-1',
      );
      final EventPublishResult okRes = await bus.publish(valid);
      expect(okRes.accepted, isTrue);
      expect(okRes.hadSubscriberFailure, isTrue);
      expect(okRes.subscriberFailures.containsKey('broken_b'), isTrue);
      expect(okRes.dispatchedSubscribers, 3);
      expect(subAIds, <String>['evt-valid-1']);
      expect(subCIds, <String>['evt-valid-1']);
      expect(bus.subscriberErrorCount, 1);

      // Duplicate ID suppressed cleanly
      final EventPublishResult dupIdRes = await bus.publish(valid);
      expect(dupIdRes.accepted, isFalse);
      expect(dupIdRes.duplicate, isTrue);
      expect(bus.suppressedDuplicateCount, 1);
    });
  });

  group('Task 3: SlidingWindowStore expiration, late events, bounds & clock', () {
    test('Supports late-arrival grace, window expiration, and memory caps', () {
      final ManualAegisClock clock = ManualAegisClock(
        DateTime.utc(2026, 6, 1, 12, 10, 0),
      );
      final SlidingWindowStore store = SlidingWindowStore(
        windowSeconds: 300,
        lateArrivalGraceSeconds: 60,
        maxEventsPerBucket: 3,
        clock: clock,
      );

      SecurityEvent mkEvent(String id, DateTime eventTime) => SecurityEvent(
            eventId: id,
            eventType: EventType.urlInspection,
            sourceModule: 'mobile_url_classifier',
            eventTimeUtc: eventTime,
            ingestTimeUtc: clock.nowUtc(),
            riskScore: 0.25,
            modelVersion: 'v1',
            status: EventStatus.benign,
            qualityStatus: QualityStatus.notApplicable,
            evidenceReference: 'https://example.org/$id',
            privacyClassification: PrivacyClassification.pseudonymizedRisk,
            correlationId: 'bucket-1',
          );

      // 1. Fresh event accepted
      final WindowInsertionResult r1 = store.insert(
        mkEvent('e1', clock.nowUtc()),
      );
      expect(r1.status, WindowInsertionStatus.accepted);

      // 2. Late event within window+grace (320s old -> late grace accepts)
      final WindowInsertionResult r2 = store.insert(
        mkEvent(
          'e2',
          clock.nowUtc().subtract(const Duration(seconds: 320)),
        ),
      );
      expect(r2.status, WindowInsertionStatus.acceptedLate);

      // 3. Too-old event (365s > 300+60) rejected as expired
      final WindowInsertionResult r3 = store.insert(
        mkEvent(
          'e3',
          clock.nowUtc().subtract(const Duration(seconds: 365)),
        ),
      );
      expect(r3.status, WindowInsertionStatus.rejectedExpiredLate);

      // 4. Memory cap evicts oldest when exceeding 3 events in bucket
      clock.advance(const Duration(seconds: 1));
      store.insert(mkEvent('e4', clock.nowUtc()));
      clock.advance(const Duration(seconds: 1));
      store.insert(mkEvent('e5', clock.nowUtc()));

      final List<WindowEntry> entries = store.getActiveEntries(
        correlationId: 'bucket-1',
        referenceTimeUtc: clock.nowUtc(),
      );
      expect(entries.length, 3);

      // 5. Advancing clock beyond 300s expires the entire window
      clock.advance(const Duration(seconds: 400));
      final List<WindowEntry> expired = store.getActiveEntries(
        correlationId: 'bucket-1',
        referenceTimeUtc: clock.nowUtc(),
      );
      expect(expired, isEmpty);
    });
  });

  group('Task 5: 24-Permutation invariance matching Python BaselineFusionEngine', () {
    test('All 24 permutations produce identical score, RiskLevel.critical, and decisionId', () async {
      final DateTime base = DateTime.utc(2026, 6, 1, 12, 0, 0);
      final List<SecurityEvent> events = <SecurityEvent>[
        SecurityEvent(
          eventId: 'perm-spk',
          eventType: EventType.speakerVerification,
          sourceModule: 'ecapa_tdnn',
          eventTimeUtc: base.add(const Duration(seconds: 1)),
          ingestTimeUtc: base.add(const Duration(seconds: 1)),
          confidence: 0.85,
          riskScore: 0.85,
          modelVersion: 'ecapa-1',
          status: EventStatus.nonMatch,
          qualityStatus: QualityStatus.ok,
          evidenceReference: 'ref-spk',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: 'corr-perm-24',
        ),
        SecurityEvent(
          eventId: 'perm-spoof',
          eventType: EventType.audioAntiSpoof,
          sourceModule: 'aasist',
          eventTimeUtc: base.add(const Duration(seconds: 2)),
          ingestTimeUtc: base.add(const Duration(seconds: 2)),
          confidence: 0.88,
          riskScore: 0.88,
          modelVersion: 'aasist-1',
          status: EventStatus.spoofSuspected,
          qualityStatus: QualityStatus.ok,
          evidenceReference: 'ref-spoof',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: 'corr-perm-24',
        ),
        SecurityEvent(
          eventId: 'perm-live',
          eventType: EventType.challengeLiveness,
          sourceModule: 'challenge_asr',
          eventTimeUtc: base.add(const Duration(seconds: 3)),
          ingestTimeUtc: base.add(const Duration(seconds: 3)),
          riskScore: 0.80,
          modelVersion: 'whisper-1',
          status: EventStatus.failed,
          qualityStatus: QualityStatus.ok,
          evidenceReference: 'ref-live',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: 'corr-perm-24',
        ),
        SecurityEvent(
          eventId: 'perm-url',
          eventType: EventType.urlInspection,
          sourceModule: 'smart_url_inspector',
          eventTimeUtc: base.add(const Duration(seconds: 4)),
          ingestTimeUtc: base.add(const Duration(seconds: 4)),
          confidence: 0.72,
          riskScore: 0.72,
          modelVersion: 'url-1',
          status: EventStatus.suspicious,
          qualityStatus: QualityStatus.notApplicable,
          evidenceReference: 'https://verify-account-now.example/login',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: 'corr-perm-24',
        ),
      ];

      final List<List<SecurityEvent>> allPerms = _permutations(events);
      expect(allPerms.length, 24);

      double? baselineScore;
      String? baselineDecisionId;

      for (final List<SecurityEvent> order in allPerms) {
        final LocalRiskFusionRepository repo = LocalRiskFusionRepository(
          windowSeconds: 300,
        );
        for (final SecurityEvent ev in order) {
          await repo.ingestEvent(ev);
        }
        final FusionDecision decision = await repo.evaluateWindow(
          correlationId: 'corr-perm-24',
          referenceTimeUtc: base.add(const Duration(seconds: 10)),
        );
        expect(decision.riskLevel, RiskLevel.critical);
        expect(decision.recommendedAction, RecommendedAction.requireStepUpAuth);
        baselineScore ??= decision.aggregatedRiskScore;
        baselineDecisionId ??= decision.decisionId;
        expect(decision.aggregatedRiskScore, baselineScore);
        expect(decision.decisionId, baselineDecisionId);
      }
    });
  });

  group('Task 4: Fix UNKNOWN URL Risk Inflation Regression', () {
    test('Offline benign-looking UNKNOWN URL (e.g. htmhell.dev) never inflates to HIGH', () async {
      final File assetFile = File('assets/models/url_classifier_weights.json');
      expect(assetFile.existsSync(), isTrue);
      final PureDartUrlClassifier classifier = PureDartUrlClassifier(
        weights: UrlClassifierWeights.fromJsonString(
          assetFile.readAsStringSync(),
        ),
      );

      final ManualAegisClock clock = ManualAegisClock(
        DateTime.utc(2026, 6, 1, 13, 0, 0),
      );
      final _TestBridge bridge = _TestBridge();
      final AegisAppState state = AegisAppState(
        fusionRepository: LocalRiskFusionRepository(clock: clock),
        platformBridge: bridge,
        urlClassifier: classifier,
        domainIntel: LocalDomainIntelligence()..addControlledTestDomains(),
        clock: clock,
      );

      // Observed device log URL: raw prob 0.668879 < 0.675 previously became HIGH!
      final UrlInspectionReport htmhell = await state.inspectUrlLocally(
        'https://www.htmhell.dev/adventcalendar/2026/21/',
      );
      expect(htmhell.status, EventStatus.unknown);
      expect(htmhell.confidence, isNull);
      expect(htmhell.indicators, isEmpty);
      expect(htmhell.riskScore, lessThan(0.35));
      expect(htmhell.reasonParams['rawProbability'], isNotNull);
      expect(state.latestDecision, isNotNull);
      expect(state.latestDecision!.riskLevel, RiskLevel.low);
      // Calibrated informational/low UNKNOWN URL must NOT trigger an active warning alert
      expect(state.activeAlerts, isEmpty);

      // UNKNOWN URL with structural/scope indicator (VPN domain-only inspection)
      // warns calmly as MEDIUM, never inflates to HIGH
      clock.advance(const Duration(seconds: 5));
      final UrlInspectionReport vpnDomainUnknown = await state.inspectUrlLocally(
        'www.htmhell.dev',
        source: UrlDetectionSource.localVpnDns,
        domainOnly: true,
      );
      expect(vpnDomainUnknown.status, EventStatus.unknown);
      expect(vpnDomainUnknown.indicators, contains('DOMAIN_ONLY_INSPECTION'));
      expect(vpnDomainUnknown.riskScore, inInclusiveRange(0.35, 0.59));
      expect(state.latestDecision!.riskLevel, RiskLevel.medium);

      // Direct LocalRiskFusionRepository calibration check against uncalibrated raw 0.668879
      final LocalRiskFusionRepository directFusion = LocalRiskFusionRepository(
        clock: clock,
      );
      await directFusion.ingestEvent(
        SecurityEvent(
          eventId: 'raw-unknown-1',
          eventType: EventType.urlInspection,
          sourceModule: 'mobile_url_classifier',
          eventTimeUtc: clock.nowUtc(),
          ingestTimeUtc: clock.nowUtc(),
          riskScore: 0.668879,
          modelVersion: 'aegis-url-logreg-v1',
          status: EventStatus.unknown,
          qualityStatus: QualityStatus.notApplicable,
          evidenceReference: 'https://www.htmhell.dev/adventcalendar/2026/21/',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: 'corr-direct-unknown',
          attributes: const <String, Object?>{'indicator_count': 0},
        ),
      );
      final FusionDecision cappedDecision = await directFusion.evaluateWindow(
        correlationId: 'corr-direct-unknown',
        referenceTimeUtc: clock.nowUtc(),
      );
      expect(cappedDecision.riskLevel, RiskLevel.low);
      expect(cappedDecision.aggregatedRiskScore, lessThanOrEqualTo(0.30));
      expect(
        cappedDecision.uncertainties.any(
          (String u) => u.startsWith('UNKNOWN_URL_RISK_CAPPED'),
        ),
        isTrue,
      );

      // Shortened unexpanded URL remains SUSPICIOUS
      clock.advance(const Duration(seconds: 5));
      final UrlInspectionReport shortener = await state.inspectUrlLocally(
        'https://bit.ly/3xTest',
      );
      expect(shortener.status, EventStatus.suspicious);
      expect(shortener.riskTier, UrlRiskTier.suspicious);

      // Known phishing / spoof URL remains MALICIOUS + CRITICAL + immediate alert
      clock.advance(const Duration(seconds: 5));
      final UrlInspectionReport phishing = await state.inspectUrlLocally(
        'http://allegrolokalnie.oferta-specjalna8734.cfd/item',
      );
      expect(phishing.status, EventStatus.malicious);
      expect(phishing.riskTier, UrlRiskTier.highRisk);
      expect(state.latestDecision!.riskLevel, RiskLevel.critical);
      expect(state.activeAlerts, isNotEmpty);
    });
  });

  group('Task 6 & Task 2: AegisAlertManager & independent pipeline isolation', () {
    test('Immediate alerts, grouping, dismissal, escalation, and bus subscriber isolation', () async {
      final ManualAegisClock clock = ManualAegisClock(
        DateTime.utc(2026, 6, 1, 14, 0, 0),
      );
      final AegisEventBus bus = AegisEventBus(clock: clock);
      final AegisAlertManager alerts = AegisAlertManager(
        cooldown: const Duration(seconds: 120),
        clock: clock,
      );
      final AegisAppState state = AegisAppState(
        fusionRepository: LocalRiskFusionRepository(clock: clock),
        platformBridge: _TestBridge(),
        domainIntel: LocalDomainIntelligence()..addControlledTestDomains(),
        clock: clock,
        eventBus: bus,
        alertManager: alerts,
      );

      // Even if a downstream subscriber fails, URL detection + alert still succeed
      bus.subscribe('faulty_analytics', (SecurityEvent e) async {
        throw Exception('Analytics DB down');
      });

      final UrlInspectionReport malicious = await state.inspectUrlLocally(
        'https://aegis-phish-test.invalid/login',
      );
      expect(malicious.status, EventStatus.malicious);
      expect(state.activeAlerts.length, 1);
      final AegisAlertRecord active = state.activeAlerts.first;
      expect(active.severity, AlertSeverity.critical);
      expect(alerts.groupedActiveAlerts().isNotEmpty, isTrue);

      // User dismisses alert; stayed dismissed for equal severity inside cooldown
      final AegisAlertRecord? dismissed = state.dismissAlert(active.alertKey);
      expect(dismissed?.state, AlertLifecycleState.dismissed);
      expect(state.activeAlerts, isEmpty);

      // Re-processing an equal HIGH/CRITICAL with same key during cooldown suppresses re-notify
      clock.advance(const Duration(seconds: 10));
      final AlertTransitionResult repeat = alerts.processEvent(
        SecurityEvent(
          eventId: 'repeat-1',
          eventType: EventType.urlInspection,
          sourceModule: 'mobile_url_classifier',
          eventTimeUtc: clock.nowUtc(),
          ingestTimeUtc: clock.nowUtc(),
          confidence: 0.92,
          riskScore: 0.92,
          modelVersion: 'url-1',
          status: EventStatus.malicious,
          qualityStatus: QualityStatus.notApplicable,
          evidenceReference: 'https://aegis-phish-test.invalid/login',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: active.alertKey,
        ),
      );
      expect(repeat.shouldNotifyUser, isFalse);

      // Separate MEDIUM alert escalates to CRITICAL -> overrides dismissal
      clock.advance(const Duration(seconds: 15));
      final AlertTransitionResult medRes = alerts.processEvent(
        SecurityEvent(
          eventId: 'med-1',
          eventType: EventType.urlInspection,
          sourceModule: 'mobile_url_classifier',
          eventTimeUtc: clock.nowUtc(),
          ingestTimeUtc: clock.nowUtc(),
          confidence: 0.55,
          riskScore: 0.55,
          modelVersion: 'url-1',
          status: EventStatus.suspicious,
          qualityStatus: QualityStatus.notApplicable,
          evidenceReference: 'https://bit.ly/med',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: 'corr-esc',
        ),
      );
      expect(medRes.shouldNotifyUser, isTrue);
      alerts.dismiss('corr-esc');
      clock.advance(const Duration(seconds: 5));
      final AlertTransitionResult escRes = alerts.processEvent(
        SecurityEvent(
          eventId: 'crit-1',
          eventType: EventType.audioAntiSpoof,
          sourceModule: 'aasist_onnx_mobile',
          eventTimeUtc: clock.nowUtc(),
          ingestTimeUtc: clock.nowUtc(),
          confidence: 0.95,
          riskScore: 0.95,
          modelVersion: 'aasist-1',
          status: EventStatus.spoofSuspected,
          qualityStatus: QualityStatus.ok,
          evidenceReference: 'on-device-onnx',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: 'corr-esc',
        ),
      );
      expect(escRes.shouldNotifyUser, isTrue);
      expect(escRes.record.state, AlertLifecycleState.escalated);
      expect(bus.subscriberErrorCount, greaterThanOrEqualTo(1));
    });

    test('Peer lower-severity signal in same correlationId never expires critical alert', () async {
      final ManualAegisClock clock = ManualAegisClock(
        DateTime.utc(2026, 6, 1, 14, 30, 0),
      );
      final AegisAlertManager alerts = AegisAlertManager(clock: clock);

      // 1. AASIST emits CRITICAL deepfake alert for corr-voice-1
      final AlertTransitionResult crit = alerts.processEvent(
        SecurityEvent(
          eventId: 'ev-aasist-1',
          eventType: EventType.audioAntiSpoof,
          sourceModule: 'aasist_onnx_mobile',
          eventTimeUtc: clock.nowUtc(),
          ingestTimeUtc: clock.nowUtc(),
          confidence: 0.94,
          riskScore: 0.94,
          modelVersion: 'aasist-v1',
          status: EventStatus.spoofSuspected,
          qualityStatus: QualityStatus.ok,
          evidenceReference: 'on-device-onnx',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: 'corr-voice-1',
        ),
      );
      expect(crit.shouldNotifyUser, isTrue);
      expect(crit.record.severity, AlertSeverity.critical);

      // 2. Peer ChallengeLiveness=UNAVAILABLE & SpeakerVerification=MATCH share corr-voice-1
      alerts.processEvent(
        SecurityEvent(
          eventId: 'ev-live-1',
          eventType: EventType.challengeLiveness,
          sourceModule: 'local_asr_unavailable',
          eventTimeUtc: clock.nowUtc(),
          ingestTimeUtc: clock.nowUtc(),
          modelVersion: 'unavailable',
          status: EventStatus.unavailable,
          qualityStatus: QualityStatus.ok,
          evidenceReference: 'offline-liveness-unavailable',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: 'corr-voice-1',
        ),
      );
      alerts.processEvent(
        SecurityEvent(
          eventId: 'ev-ecapa-1',
          eventType: EventType.speakerVerification,
          sourceModule: 'ecapa_onnx_mobile',
          eventTimeUtc: clock.nowUtc(),
          ingestTimeUtc: clock.nowUtc(),
          confidence: 0.91,
          riskScore: 0.10,
          modelVersion: 'ecapa-v1',
          status: EventStatus.match,
          qualityStatus: QualityStatus.ok,
          evidenceReference: 'on-device-onnx',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: 'corr-voice-1',
        ),
      );

      final AegisAlertRecord? kept = alerts.getAlert('corr-voice-1');
      expect(kept, isNotNull);
      expect(kept!.state, AlertLifecycleState.newAlert);
      expect(kept.severity, AlertSeverity.critical);
      expect(kept.isActiveForDisplay, isTrue);
    });
  });

  group('Phase 2 Comprehensive Audit: Producers, 2/6 Permutations, Edge Cases & Security', () {
    test('All real Flutter producers (Audio, URL, Link Intent, VPN, Biometric Step-Up) publish to EventBus', () async {
      final ManualAegisClock clock = ManualAegisClock(
        DateTime.utc(2026, 6, 1, 15, 0, 0),
      );
      final _AuditBridge bridge = _AuditBridge();
      final AegisEventBus bus = AegisEventBus(clock: clock);
      final List<SecurityEvent> observed = <SecurityEvent>[];
      bus.subscribe('audit_tap', (SecurityEvent e) async {
        observed.add(e);
      });
      bus.subscribe('crashing_tap', (SecurityEvent e) async {
        throw StateError('Simulated audit crash');
      });

      final AegisAppState state = AegisAppState(
        fusionRepository: LocalRiskFusionRepository(clock: clock),
        platformBridge: bridge,
        domainIntel: LocalDomainIntelligence()..addControlledTestDomains(),
        clock: clock,
        eventBus: bus,
      );

      // 1. Audio producer
      await state.runVoiceCheck(
        mono16kSamples: List<double>.filled(16000, 0.05),
        financialAction: true,
      );
      expect(
        observed.where((SecurityEvent e) => e.modality == EventModality.audio).length,
        3,
      );
      // Critical spoof alert MUST remain active after peer liveness/speaker events
      expect(
        state.activeAlerts.any((AegisAlertRecord a) => a.severity == AlertSeverity.critical),
        isTrue,
      );

      // 2. Link Interception (ACTION_SEND & ACTION_VIEW)
      clock.advance(const Duration(seconds: 5));
      await state.handleIncomingUrlIntent(
        const IncomingUrlPayload(
          rawUrl: 'Check https://aegis-phish-test.invalid/login now',
          source: UrlDetectionSource.androidActionSend,
        ),
        checkRedirects: false,
      );
      expect(state.pendingConfirmationReport, isNotNull);
      expect(bridge.openedUrls, isEmpty);

      // Confirming Go Back blocks without re-publishing duplicate URL_INSPECTION
      final int beforeConfirmCount = observed.length;
      await state.confirmPendingUrlAction(UrlConfirmationAction.goBackBlocked);
      expect(observed.length, beforeConfirmCount);
      expect(bridge.openedUrls, isEmpty);

      // 3. Native Android VPN domain event producer (DNS + SNI)
      clock.advance(const Duration(seconds: 5));
      await state.handleVpnNativeEvent(<String, Object?>{
        'kind': 'status',
        'status': 'ACTIVE',
        'consentGranted': true,
      });
      final int afterStatusCount = observed.length;
      await state.handleVpnNativeEvent(<String, Object?>{
        'kind': 'domain_event',
        'domain': 'aegis-phish-test.invalid',
        'source': 'LOCAL_VPN_SNI',
        'blocked': true,
      });
      expect(observed.length, afterStatusCount + 1);
      expect(observed.last.sourceModule, 'android_vpn_domain_inspector');
      expect(observed.last.modality, EventModality.url);

      // 4. Biometric Step-Up producer
      clock.advance(const Duration(seconds: 5));
      await state.performBiometricStepUp();
      expect(observed.last.eventType, EventType.userStepUp);
      expect(observed.last.modality, EventModality.user);
      expect(observed.last.status, EventStatus.passed);

      expect(bus.subscriberErrorCount, observed.length);
    });

    test('Cross-modal permutations (Audio<->URL 2! and Platform<->Audio<->URL 6!) are invariant', () async {
      final DateTime t0 = DateTime.utc(2026, 6, 1, 16, 0, 0);
      final SecurityEvent plat = SecurityEvent(
        eventId: 'tri-plat',
        eventType: EventType.platformSecurity,
        sourceModule: 'overlay_guard',
        eventTimeUtc: t0,
        ingestTimeUtc: t0,
        confidence: 0.90,
        riskScore: 0.70,
        modelVersion: 'plat-1',
        status: EventStatus.suspicious,
        qualityStatus: QualityStatus.notApplicable,
        evidenceReference: 'overlay-flag',
        privacyClassification: PrivacyClassification.pseudonymizedRisk,
        correlationId: 'corr-tri',
      );
      final SecurityEvent audio = SecurityEvent(
        eventId: 'tri-aud',
        eventType: EventType.audioAntiSpoof,
        sourceModule: 'aasist',
        eventTimeUtc: t0.add(const Duration(seconds: 2)),
        ingestTimeUtc: t0.add(const Duration(seconds: 2)),
        confidence: 0.80,
        riskScore: 0.80,
        modelVersion: 'aasist-1',
        status: EventStatus.spoofSuspected,
        qualityStatus: QualityStatus.ok,
        evidenceReference: 'audio-ref',
        privacyClassification: PrivacyClassification.pseudonymizedRisk,
        correlationId: 'corr-tri',
      );
      final SecurityEvent url = SecurityEvent(
        eventId: 'tri-url',
        eventType: EventType.urlInspection,
        sourceModule: 'url_cls',
        eventTimeUtc: t0.add(const Duration(seconds: 4)),
        ingestTimeUtc: t0.add(const Duration(seconds: 4)),
        confidence: 0.75,
        riskScore: 0.75,
        modelVersion: 'url-1',
        status: EventStatus.malicious,
        qualityStatus: QualityStatus.notApplicable,
        evidenceReference: 'https://phish.example.invalid',
        privacyClassification: PrivacyClassification.pseudonymizedRisk,
        correlationId: 'corr-tri',
      );

      // Pairwise Audio <-> URL
      double? pairScore;
      for (final List<SecurityEvent> pair in <List<SecurityEvent>>[
        <SecurityEvent>[audio, url],
        <SecurityEvent>[url, audio],
      ]) {
        final LocalRiskFusionRepository r = LocalRiskFusionRepository();
        for (final SecurityEvent e in pair) {
          await r.ingestEvent(e);
        }
        final FusionDecision d = await r.evaluateWindow(
          correlationId: 'corr-tri',
          referenceTimeUtc: t0.add(const Duration(seconds: 10)),
        );
        pairScore ??= d.aggregatedRiskScore;
        expect(d.aggregatedRiskScore, pairScore);
      }

      // 3-way PlatformSecurity <-> Audio <-> URL (all 6 permutations)
      String? triId;
      double? triScore;
      for (final List<SecurityEvent> perm in _permutations(<SecurityEvent>[
        plat,
        audio,
        url,
      ])) {
        final LocalRiskFusionRepository r = LocalRiskFusionRepository();
        for (final SecurityEvent e in perm) {
          await r.ingestEvent(e);
        }
        final FusionDecision d = await r.evaluateWindow(
          correlationId: 'corr-tri',
          referenceTimeUtc: t0.add(const Duration(seconds: 10)),
        );
        triId ??= d.decisionId;
        triScore ??= d.aggregatedRiskScore;
        expect(d.decisionId, triId);
        expect(d.aggregatedRiskScore, triScore);
        expect(d.riskLevel, RiskLevel.critical);
      }
    });

    test('Future skew rejection, duplicate evidence fingerprint, repeated-source non-inflation & secret guards', () async {
      final ManualAegisClock clock = ManualAegisClock(
        DateTime.utc(2026, 6, 1, 17, 0, 0),
      );
      final SlidingWindowStore win = SlidingWindowStore(clock: clock);
      final LocalRiskFusionRepository repo = LocalRiskFusionRepository(
        clock: clock,
        windowStore: win,
      );

      // Future skew > 30s rejected
      final WindowInsertionResult skewRej = win.insert(
        SecurityEvent(
          eventId: 'skew-bad',
          eventType: EventType.urlInspection,
          sourceModule: 'mobile_url_classifier',
          eventTimeUtc: clock.nowUtc().add(const Duration(seconds: 45)),
          ingestTimeUtc: clock.nowUtc(),
          riskScore: 0.90,
          modelVersion: 'v1',
          status: EventStatus.malicious,
          qualityStatus: QualityStatus.notApplicable,
          evidenceReference: 'https://bad.invalid',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: 'corr-sec',
        ),
      );
      expect(skewRej.status, WindowInsertionStatus.rejectedFutureSkew);

      // Duplicate evidence fingerprint (different eventId, identical semantic evidence) rejected
      final SecurityEvent ev1 = SecurityEvent(
        eventId: 'dup-fp-1',
        eventType: EventType.urlInspection,
        sourceModule: 'mobile_url_classifier',
        eventTimeUtc: clock.nowUtc(),
        ingestTimeUtc: clock.nowUtc(),
        riskScore: 0.72,
        modelVersion: 'v1',
        status: EventStatus.suspicious,
        qualityStatus: QualityStatus.notApplicable,
        evidenceReference: 'https://bit.ly/same',
        privacyClassification: PrivacyClassification.pseudonymizedRisk,
        correlationId: 'corr-fp',
      );
      final SecurityEvent ev2SameEvidence = SecurityEvent(
        eventId: 'dup-fp-2',
        eventType: EventType.urlInspection,
        sourceModule: 'mobile_url_classifier',
        eventTimeUtc: clock.nowUtc(),
        ingestTimeUtc: clock.nowUtc(),
        riskScore: 0.72,
        modelVersion: 'v1',
        status: EventStatus.suspicious,
        qualityStatus: QualityStatus.notApplicable,
        evidenceReference: 'https://bit.ly/same',
        privacyClassification: PrivacyClassification.pseudonymizedRisk,
        correlationId: 'corr-fp',
      );
      expect(win.insert(ev1).status, WindowInsertionStatus.accepted);
      expect(win.insert(ev2SameEvidence).status, WindowInsertionStatus.duplicateEvidence);

      // Repeated higher/equal events from same (sourceModule, eventType) do NOT double-count
      await repo.ingestEvent(ev1);
      final FusionDecision dRepeated = await repo.evaluateWindow(
        correlationId: 'corr-fp',
        referenceTimeUtc: clock.nowUtc(),
      );
      expect(dRepeated.contributions.length, 1);
      expect(dRepeated.aggregatedRiskScore, 0.72);

      // Secret patterns & oversized fields rejected cleanly
      for (final String leakyRef in <String>[
        'api_key=sk_live_abc12345',
        'password=supersecret',
        'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
        'data:audio/wav;base64,UklGRg==',
        'x' * 257,
      ]) {
        expect(
          () => SecurityEvent(
            eventId: 'sec-ref',
            eventType: EventType.urlInspection,
            sourceModule: 'url',
            eventTimeUtc: clock.nowUtc(),
            ingestTimeUtc: clock.nowUtc(),
            riskScore: 0.1,
            modelVersion: 'v1',
            status: EventStatus.unknown,
            qualityStatus: QualityStatus.notApplicable,
            evidenceReference: leakyRef,
            privacyClassification: PrivacyClassification.pseudonymizedRisk,
          ),
          throwsFormatException,
        );
      }

      // Non-UTC timestamp rejected cleanly
      expect(
        () => SecurityEvent(
          eventId: 'non-utc',
          eventType: EventType.urlInspection,
          sourceModule: 'url',
          eventTimeUtc: DateTime(2026, 6, 1, 12, 0),
          ingestTimeUtc: clock.nowUtc(),
          riskScore: 0.1,
          modelVersion: 'v1',
          status: EventStatus.unknown,
          qualityStatus: QualityStatus.notApplicable,
          evidenceReference: 'https://example.org',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
        ),
        throwsFormatException,
      );
    });

    test('UNKNOWN calibration matrix: missing reputation, malformed, known benign, capped 0.30 & 0.59', () async {
      final File assetFile = File('assets/models/url_classifier_weights.json');
      final PureDartUrlClassifier classifier = PureDartUrlClassifier(
        weights: UrlClassifierWeights.fromJsonString(
          assetFile.readAsStringSync(),
        ),
      );
      final ManualAegisClock clock = ManualAegisClock(
        DateTime.utc(2026, 6, 1, 18, 0, 0),
      );
      // Missing reputation / completely empty domain intelligence (offline)
      final AegisAppState emptyIntelState = AegisAppState(
        fusionRepository: LocalRiskFusionRepository(clock: clock),
        platformBridge: _TestBridge(),
        urlClassifier: classifier,
        domainIntel: LocalDomainIntelligence(),
        clock: clock,
      );

      final UrlInspectionReport htmhellEmpty = await emptyIntelState.inspectUrlLocally(
        'https://www.htmhell.dev/adventcalendar/2026/21/',
      );
      expect(htmhellEmpty.status, EventStatus.unknown);
      expect(htmhellEmpty.riskScore, lessThanOrEqualTo(0.30));
      expect(emptyIntelState.latestDecision!.riskLevel, RiskLevel.low);

      // Known benign allowlisted domain with reputation
      final AegisAppState withIntelState = AegisAppState(
        fusionRepository: LocalRiskFusionRepository(clock: clock),
        platformBridge: _TestBridge(),
        urlClassifier: classifier,
        domainIntel: LocalDomainIntelligence(
          allowlistedCleanDomains: <String>{'google.com'},
        ),
        clock: clock,
      );
      clock.advance(const Duration(seconds: 3));
      final UrlInspectionReport googleClean = await withIntelState.inspectUrlLocally(
        'https://google.com/',
      );
      expect(googleClean.status, EventStatus.benign);
      expect(withIntelState.latestDecision!.riskLevel, RiskLevel.low);

      // Malformed / unsafe scheme rejected cleanly without auto-open
      clock.advance(const Duration(seconds: 3));
      final UrlInspectionReport malformed = await withIntelState.inspectUrlLocally(
        'javascript:alert(1)',
      );
      expect(malformed.status, EventStatus.blocked);
      expect(malformed.recommendedAction, RecommendedAction.blockLinkUntilConfirmed);

      // Direct 0.59 cap verification when indicators exist on UNKNOWN event
      final LocalRiskFusionRepository direct = LocalRiskFusionRepository(clock: clock);
      await direct.ingestEvent(
        SecurityEvent(
          eventId: 'cap-59',
          eventType: EventType.urlInspection,
          sourceModule: 'mobile_url_classifier',
          eventTimeUtc: clock.nowUtc(),
          ingestTimeUtc: clock.nowUtc(),
          confidence: 0.50,
          riskScore: 0.674,
          modelVersion: 'url-1',
          status: EventStatus.unknown,
          qualityStatus: QualityStatus.notApplicable,
          evidenceReference: 'https://unknown.example/item',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: 'corr-cap-59',
          attributes: const <String, Object?>{'indicator_count': 2},
        ),
      );
      final FusionDecision d59 = await direct.evaluateWindow(
        correlationId: 'corr-cap-59',
        referenceTimeUtc: clock.nowUtc(),
      );
      expect(d59.riskLevel, RiskLevel.medium);
      expect(d59.aggregatedRiskScore, 0.59);
    });
  });
}

class _AuditBridge extends _TestBridge {
  final List<String> openedUrls = <String>[];

  @override
  Future<NativeInferenceResponse> runOnDeviceInference({
    required String modelId,
    required List<double> mono16kSamples,
    bool enroll = false,
  }) async {
    if (modelId == 'ecapa_tdnn') {
      return const NativeInferenceResponse(
        available: true,
        status: 'MATCH',
        score: 0.90,
        modelVersion: 'ecapa-audit',
        message: 'Match',
      );
    }
    return const NativeInferenceResponse(
      available: true,
      status: 'SPOOF_SUSPECTED',
      score: 0.94,
      modelVersion: 'aasist-audit',
      message: 'Spoof detected',
    );
  }

  @override
  Future<NativeStepUpResponse> authenticateStepUp({
    required String localizedReason,
  }) async {
    return const NativeStepUpResponse(
      status: StepUpAuthStatus.approved,
      factorType: 'android_biometric_prompt',
      message: 'Verified',
    );
  }

  @override
  Future<bool> openUrlInExternalBrowser({required String url}) async {
    openedUrls.add(url);
    return true;
  }
}
