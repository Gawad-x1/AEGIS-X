import 'dart:io';

import '../../lib/application/aegis_app_state.dart';
import '../../lib/core/l10n/app_localizations.dart';
import '../../lib/core/platform/aegis_platform_bridge.dart';
import '../../lib/data/repositories/local_risk_fusion_repository.dart';
import '../../lib/domain/models/fusion_decision.dart';
import '../../lib/domain/models/security_event.dart';
import '../../lib/domain/repositories/aegis_repositories.dart';

void _expect(bool condition, String message) {
  if (!condition) {
    throw StateError('Assertion failed: $message');
  }
}

class _RecordingBridge extends UnavailableNativePlatformBridge {
  _RecordingBridge() : super(platformLabel: 'test');

  final List<String> logs = <String>[];

  @override
  void logDiagnostic(
    String tag,
    String message, {
    bool isError = false,
    Object? error,
    StackTrace? stackTrace,
  }) {
    logs.add('[$tag] $message${error != null ? ' | $error' : ''}');
  }
}

Future<void> main() async {
  // 1. Localization RTL/LTR check (AX-703)
  final _RecordingBridge testBridge = _RecordingBridge();
  final AegisAppState state = AegisAppState(
    fusionRepository: LocalRiskFusionRepository(onLog: testBridge.logDiagnostic),
    platformBridge: testBridge,
  );
  _expect(!state.strings.isRtl, 'English must be LTR');
  await state.toggleLocale();
  _expect(
    state.locale == AegisLocale.ar && state.strings.isRtl,
    'Arabic must be RTL',
  );
  _expect(state.strings.onboardingTitle.isNotEmpty, 'Arabic title present');
  await state.toggleLocale();

  // 2. Onboarding & consent gate (AX-705 / AX-707)
  _expect(
    !state.canEnrollVoice,
    'Cannot enroll before consent & mic permission',
  );
  await state.completeOnboarding(voiceConsent: true, cloudConsent: false);
  _expect(!state.canEnrollVoice, 'Cannot enroll without mic permission');
  state.microphonePermissionGranted = true;
  _expect(state.canEnrollVoice, 'Can enroll after consent + mic permission');

  // 3. Voice check never fabricates scores when models are missing (AX-706 / AX-708)
  final VoiceAnalysisReport voiceRep = await state.runVoiceCheck(
    mono16kSamples: List<double>.filled(16000, 0.0),
    financialAction: true,
  );
  _expect(
    voiceRep.speakerStatus == EventStatus.modelUnavailable,
    'Missing speaker checkpoint must return MODEL_UNAVAILABLE',
  );
  _expect(voiceRep.speakerSimilarity == null, 'No fake speaker score allowed');
  _expect(voiceRep.spoofScore == null, 'No fake spoof score allowed');
  _expect(
    voiceRep.stepUpRequired,
    'Step-up required when financialAction or unavailable',
  );

  // 4. Local URL scanner blocks SSRF & never labels unknown URLs safe (AX-709)
  final UrlInspectionReport ssrfRes = await state.inspectUrlLocally(
    'http://169.254.169.254/latest/meta-data/',
  );
  _expect(
    ssrfRes.status == EventStatus.blocked,
    'Metadata URL must be blocked',
  );

  final UrlInspectionReport unknownRes = await state.inspectUrlLocally(
    'https://example.org/login',
  );
  _expect(
    unknownRes.status == EventStatus.unknown,
    'Offline/unverified URL must stay UNKNOWN, not BENIGN',
  );

  // 5. Order-agnostic local baseline fusion parity (AX-710 / AX-908)
  final DateTime t0 = DateTime.utc(2026, 11, 26, 10, 0, 0);
  final SecurityEvent spoofEv = SecurityEvent(
    eventId: 'e-spoof-1',
    eventType: EventType.audioAntiSpoof,
    sourceModule: 'aasist',
    eventTimeUtc: t0,
    ingestTimeUtc: t0,
    confidence: 0.92,
    riskScore: 0.92,
    modelVersion: 'aasist-v1',
    status: EventStatus.spoofSuspected,
    qualityStatus: QualityStatus.ok,
    evidenceReference: 'spoof-ref-1',
    privacyClassification: PrivacyClassification.pseudonymizedRisk,
    correlationId: 'corr-dart',
  );
  final SecurityEvent urlEv = SecurityEvent(
    eventId: 'e-url-1',
    eventType: EventType.urlInspection,
    sourceModule: 'smart_url_inspector',
    eventTimeUtc: t0.add(const Duration(seconds: 5)),
    ingestTimeUtc: t0.add(const Duration(seconds: 5)),
    confidence: 0.90,
    riskScore: 0.90,
    modelVersion: 'url-v1',
    status: EventStatus.malicious,
    qualityStatus: QualityStatus.notApplicable,
    evidenceReference: 'url-ref-1',
    privacyClassification: PrivacyClassification.pseudonymizedRisk,
    correlationId: 'corr-dart',
  );

  final LocalRiskFusionRepository repoA = LocalRiskFusionRepository();
  await repoA.ingestEvent(spoofEv);
  await repoA.ingestEvent(urlEv);
  final FusionDecision decA = await repoA.evaluateWindow(
    correlationId: 'corr-dart',
  );

  final LocalRiskFusionRepository repoB = LocalRiskFusionRepository();
  await repoB.ingestEvent(urlEv);
  await repoB.ingestEvent(spoofEv);
  final FusionDecision decB = await repoB.evaluateWindow(
    correlationId: 'corr-dart',
  );

  _expect(
    decA.riskLevel == RiskLevel.critical &&
        decB.riskLevel == RiskLevel.critical,
    'Both arrival orders must reach CRITICAL',
  );
  _expect(
    decA.aggregatedRiskScore == decB.aggregatedRiskScore,
    'Local Dart fusion must be arrival-order invariant',
  );

  // 6. Data deletion clears profile and local events (AX-711)
  await state.fusionRepository.ingestEvent(spoofEv);
  await state.deleteAllLocalData();
  final List<SecurityEvent> afterDelete = await state.fusionRepository
      .listRecentEvents();
  _expect(
    afterDelete.isEmpty,
    'Events must be cleared after deleteAllLocalData',
  );

  // 7. Diagnostic log tag coverage for AEGIS_WHISPER, AEGIS_URL, AEGIS_FUSION (start/success/error)
  _expect(
    testBridge.logs.any((String l) => l.startsWith('[AEGIS_WHISPER]')),
    'AEGIS_WHISPER logs must be emitted during voice check',
  );
  _expect(
    testBridge.logs.any((String l) => l.startsWith('[AEGIS_URL]')),
    'AEGIS_URL logs must be emitted during URL inspection',
  );
  _expect(
    testBridge.logs.any((String l) => l.startsWith('[AEGIS_FUSION]')),
    'AEGIS_FUSION logs must be emitted during fusion evaluation',
  );

  stdout.writeln(
    'DART_APP_STATE_OK: All localization, consent, URL, fusion, logging, and deletion tests passed.',
  );
}
