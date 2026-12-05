import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import '../core/events/aegis_alert_manager.dart';
import '../core/events/aegis_clock.dart';
import '../core/events/aegis_event_bus.dart';
import '../core/l10n/app_localizations.dart';
import '../core/platform/aegis_platform_bridge.dart';
import '../data/arabic_scam_analyzer.dart';
import '../data/audio_quality_analyzer.dart';
import '../data/domain_intel.dart';
import '../data/repositories/backend_api_client.dart';
import '../data/url_classifier.dart';
import '../data/url_hybrid_decision.dart';
import '../data/url_normalizer.dart';
import '../data/url_redirect_resolver.dart';
import '../domain/models/fusion_decision.dart';
import '../domain/models/security_event.dart';
import '../domain/repositories/aegis_repositories.dart';

/// Pure-Dart application state & use-case coordinator shared across Flutter screens (AX-702..AX-711).
class AegisAppState {
  AegisAppState({
    required this.fusionRepository,
    required this.platformBridge,
    this.backendApiClient,
    PureDartUrlClassifier? urlClassifier,
    LocalDomainIntelligence? domainIntel,
    this.redirectResolver,
    AegisClock? clock,
    AegisEventBus? eventBus,
    AegisAlertManager? alertManager,
    this.locale = AegisLocale.en,
    this.useArabicIndicDigits = false,
  }) : _urlClassifier = urlClassifier ?? PureDartUrlClassifier(),
       _domainIntel = domainIntel ?? LocalDomainIntelligence(),
       clock = clock ?? const SystemAegisClock(),
       eventBus =
           eventBus ??
           AegisEventBus(clock: clock ?? const SystemAegisClock()),
       alertManager =
           alertManager ??
           AegisAlertManager(clock: clock ?? const SystemAegisClock()) {
    _wireEventSubscribers();
  }

  final RiskFusionRepository fusionRepository;
  final NativePlatformBridge platformBridge;
  final BackendApiClient? backendApiClient;
  PureDartUrlClassifier _urlClassifier;
  LocalDomainIntelligence _domainIntel;
  final RedirectResolverFn? redirectResolver;
  final AegisClock clock;
  final AegisEventBus eventBus;
  final AegisAlertManager alertManager;
  final PureDartAudioQualityAnalyzer _audioQualityAnalyzer =
      const PureDartAudioQualityAnalyzer();
  final PureDartArabicScamAnalyzer _arabicScamAnalyzer =
      const PureDartArabicScamAnalyzer();
  ScamLanguageSummary? lastScamLanguageSummary;
  int _eventSeq = 0;

  String _nextEventId(String prefix, DateTime nowUtc) =>
      '$prefix-${nowUtc.microsecondsSinceEpoch}-${_eventSeq++}';

  void _wireEventSubscribers() {
    eventBus.subscribe('fusion_correlator', (SecurityEvent event) async {
      await fusionRepository.ingestEvent(event);
    });
    eventBus.subscribe('alert_manager', (SecurityEvent event) async {
      alertManager.processEvent(event);
    });
  }

  Future<EventPublishResult> _publishSecurityEvent(SecurityEvent event) async {
    final EventPublishResult res = await eventBus.publish(event);
    if (!res.accepted) {
      _log(
        'AEGIS_BUS',
        'Event skipped id=${event.eventId} dup=${res.duplicate} reason=${res.duplicateReason ?? res.validationError}',
        isError: res.validationError != null,
      );
    } else if (res.hadSubscriberFailure) {
      _log(
        'AEGIS_BUS',
        'Subscriber error isolated id=${event.eventId} failures=${res.subscriberFailures.keys.join(",")}',
        isError: true,
      );
    }
    return res;
  }

  List<AegisAlertRecord> get activeAlerts =>
      alertManager.listAlerts(activeOnly: true);

  AegisAlertRecord? dismissAlert(String alertKey) =>
      alertManager.dismiss(alertKey);

  void updateUrlClassifier(PureDartUrlClassifier classifier) {
    _urlClassifier = classifier;
  }

  void updateDomainIntelligence(LocalDomainIntelligence intel) {
    _domainIntel = intel;
  }

  LocalDomainIntelligence get domainIntelligence => _domainIntel;

  AegisLocale locale;
  bool useArabicIndicDigits;
  bool onboardingCompleted = false;
  bool voiceConsentGranted = false;
  bool cloudAnalysisConsent = false;
  bool deepUrlInspectionConsent = false;
  bool microphonePermissionGranted = false;

  /// Deep URL sandbox inspection is gated behind explicit cloud inspection consent.
  bool get canRunDeepUrlInspection =>
      cloudAnalysisConsent && deepUrlInspectionConsent;
  bool screenProtectionEnabled = true;

  // System-wide URL Protection state (Link Interception + Local VPNService)
  bool linkInterceptionEnabled = true;
  bool vpnConsentExplained = false;
  VpnStatusPayload vpnStatus = const VpnStatusPayload(
    status: VpnProtectionStatus.disconnected,
    consentGranted: false,
  );
  int blockedDestinationsCount = 0;
  int warningDestinationsCount = 0;
  String? lastDetectedThreatTarget;
  UrlInspectionReport? pendingConfirmationReport;
  final List<UrlProtectionEvent> protectionEvents = <UrlProtectionEvent>[];
  static const int maxProtectionEvents = 50;
  final Map<String, DateTime> _recentUrlEventDedupe = <String, DateTime>{};

  VoiceProfileSummary? enrolledProfile;
  VoiceAnalysisReport? lastVoiceReport;
  UrlInspectionReport? lastUrlReport;
  FusionDecision? latestDecision;
  PlatformCapabilityMatrix? platformCapabilities;
  BackendHealthStatus? backendHealth;
  BackendChallenge? activeChallenge;
  NativeStepUpResponse? lastStepUpResponse;
  bool isRecordingSession = false;
  double liveMicRms = 0.0;
  int liveMicElapsedMs = 0;
  String? lastVoiceStatusCode;
  Map<String, Object?> lastVoiceStatusParams = const <String, Object?>{};
  String? _backendSessionToken;
  List<SecurityEvent> timelineEvents = <SecurityEvent>[];

  AegisStrings get strings =>
      AegisStrings(locale, useArabicIndicDigits: useArabicIndicDigits);

  String? get lastVoiceStatusMessage => lastVoiceStatusCode == null
      ? null
      : strings.formatVoiceStatus(
          lastVoiceStatusCode,
          params: lastVoiceStatusParams,
        );

  set lastVoiceStatusMessage(String? value) {
    if (value == null) {
      lastVoiceStatusCode = null;
      lastVoiceStatusParams = const <String, Object?>{};
    }
  }

  void _setVoiceStatus(
    String code, [
    Map<String, Object?> params = const <String, Object?>{},
  ]) {
    lastVoiceStatusCode = code;
    lastVoiceStatusParams = params;
  }

  void _log(
    String tag,
    String message, {
    bool isError = false,
    Object? error,
    StackTrace? stackTrace,
  }) {
    platformBridge.logDiagnostic(
      tag,
      message,
      isError: isError,
      error: error,
      stackTrace: stackTrace,
    );
  }

  Future<void> _persistPreferences() {
    return platformBridge.savePreferences(
      localeCode: locale.languageCode,
      useArabicIndicDigits: useArabicIndicDigits,
      cloudAnalysisConsent: cloudAnalysisConsent,
      deepUrlInspectionConsent: deepUrlInspectionConsent,
    );
  }

  Future<void> setLocale(AegisLocale target) async {
    locale = target;
    await _persistPreferences();
  }

  Future<void> toggleLocale() async {
    await setLocale(
      locale == AegisLocale.en ? AegisLocale.ar : AegisLocale.en,
    );
  }

  Future<void> setArabicIndicDigits(bool enabled) async {
    useArabicIndicDigits = enabled;
    await _persistPreferences();
  }

  /// Updates optional cloud URL threat-intelligence consent and persists immediately.
  Future<void> setCloudAnalysisConsent(bool enabled) async {
    cloudAnalysisConsent = enabled;
    if (!enabled) {
      deepUrlInspectionConsent = false;
    }
    _log(
      'AEGIS_URL',
      'Updated cloudAnalysisConsent=$cloudAnalysisConsent deepUrlInspectionConsent=$deepUrlInspectionConsent',
    );
    await _persistPreferences();
  }

  /// Updates deep URL sandbox inspection consent; refuses activation without cloud consent.
  Future<void> setDeepUrlInspectionConsent(bool enabled) async {
    deepUrlInspectionConsent = enabled && cloudAnalysisConsent;
    _log(
      'AEGIS_URL',
      'Updated deepUrlInspectionConsent=$deepUrlInspectionConsent (cloudConsent=$cloudAnalysisConsent)',
    );
    await _persistPreferences();
  }

  Future<void> loadSavedPreferences() async {
    final Map<String, Object?> prefs = await platformBridge.loadPreferences();
    final String? code = prefs['localeCode']?.toString();
    if (code == 'ar') {
      locale = AegisLocale.ar;
    } else if (code == 'en') {
      locale = AegisLocale.en;
    }
    if (prefs['useArabicIndicDigits'] is bool) {
      useArabicIndicDigits = prefs['useArabicIndicDigits']! as bool;
    }
    if (prefs['cloudAnalysisConsent'] is bool) {
      cloudAnalysisConsent = prefs['cloudAnalysisConsent']! as bool;
    }
    if (prefs['deepUrlInspectionConsent'] is bool) {
      deepUrlInspectionConsent =
          (prefs['deepUrlInspectionConsent']! as bool) && cloudAnalysisConsent;
    } else {
      deepUrlInspectionConsent = false;
    }
    await restorePersistedEnrollment();
  }

  /// Restores local on-device voice enrollment summary after app restart without retaining plaintext template bytes.
  Future<bool> restorePersistedEnrollment() async {
    if (enrolledProfile != null) return true;
    try {
      final String? wrappedB64 = await platformBridge.readSecretKey(
        keyId: 'local_ecapa_template',
      );
      if (wrappedB64 != null && wrappedB64.isNotEmpty) {
        enrolledProfile = VoiceProfileSummary(
          profileId: 'local-onnx-template',
          enrolledAtUtc: clock.nowUtc(),
          sampleCount: 1,
          modelVersion:
              'speechbrain/spkrec-ecapa-voxceleb-onnx-op18-local-onnx-only',
          encryptedAtRest: true,
        );
        _log('AEGIS_ONNX', 'Restored persisted local voice enrollment state.');
        return true;
      }
    } catch (err) {
      _log(
        'AEGIS_ONNX',
        'restorePersistedEnrollment failed cleanly',
        isError: true,
        error: err,
      );
    }
    return false;
  }

  /// Explicit consent gate: enrollment cannot proceed without consent + mic permission (AX-705 / AX-707).
  bool get canEnrollVoice => voiceConsentGranted && microphonePermissionGranted;

  Future<bool> requestMicrophonePermission() async {
    final bool granted = await platformBridge.requestMicrophonePermission();
    microphonePermissionGranted = granted;
    platformCapabilities = await platformBridge.getPlatformCapabilities();
    return granted;
  }

  Future<String?> _ensureBackendToken() async {
    if (backendApiClient == null) return null;
    try {
      _backendSessionToken ??= await backendApiClient!.issueDevSessionToken(
        subjectId: 'aegis-local-user',
        deviceId: platformCapabilities?.platformName ?? 'flutter-client',
      );
      return _backendSessionToken;
    } catch (err, st) {
      _log(
        'AEGIS_HTTP',
        '_ensureBackendToken failed',
        isError: true,
        error: err,
        stackTrace: st,
      );
      return null;
    }
  }

  Future<BackendChallenge?> issueVoiceChallenge() async {
    _log(
      'AEGIS_WHISPER',
      'issueVoiceChallenge start lang=${locale.languageCode}',
    );
    try {
      final String? token = await _ensureBackendToken();
      if (token == null || backendApiClient == null) {
        _setVoiceStatus('CHALLENGE_UNAVAILABLE');
        _log(
          'AEGIS_WHISPER',
          'issueVoiceChallenge skipped: backend unreachable or offline (no on-device Whisper ASR model bundled).',
          isError: true,
        );
        return null;
      }
      final BackendChallenge? ch = await backendApiClient!.createVoiceChallenge(
        bearerToken: token,
        sessionId: 'fg-${DateTime.now().millisecondsSinceEpoch}',
        language: locale.languageCode,
      );
      activeChallenge = ch;
      if (ch == null) {
        _setVoiceStatus('CHALLENGE_UNAVAILABLE');
        _log(
          'AEGIS_WHISPER',
          'issueVoiceChallenge returned null',
          isError: true,
        );
      } else {
        _log(
          'AEGIS_WHISPER',
          'issueVoiceChallenge success id=${ch.challengeId}',
        );
      }
      return ch;
    } catch (err, st) {
      _log(
        'AEGIS_WHISPER',
        'issueVoiceChallenge exception',
        isError: true,
        error: err,
        stackTrace: st,
      );
      _setVoiceStatus('CHALLENGE_FAILED');
      return null;
    }
  }

  Future<bool> startVisibleRecording() async {
    if (!voiceConsentGranted) {
      _setVoiceStatus('CONSENT_REQUIRED');
      return false;
    }
    if (!microphonePermissionGranted) {
      final bool granted = await requestMicrophonePermission();
      if (!granted) {
        _setVoiceStatus('MIC_DENIED');
        return false;
      }
    }
    final bool started = await platformBridge.startForegroundMicCapture(
      maxDurationSeconds: 8,
    );
    isRecordingSession = started;
    liveMicRms = 0.0;
    liveMicElapsedMs = 0;
    _setVoiceStatus(started ? 'MIC_ACTIVE' : 'MIC_UNAVAILABLE');
    return started;
  }

  /// Decodes mono 16-bit PCM samples from a 44-byte RIFF WAV Base64 payload into [-1.0, 1.0].
  static List<double> decodeMono16kFromWavBase64(String wavBase64) {
    final Uint8List bytes = base64Decode(wavBase64);
    if (bytes.length <= 44) return <double>[];
    final ByteData data = ByteData.sublistView(bytes, 44);
    final int count = (bytes.length - 44) ~/ 2;
    return List<double>.generate(
      count,
      (int i) => data.getInt16(i * 2, Endian.little) / 32767.0,
      growable: false,
    );
  }

  Future<VoiceProfileSummary?> stopRecordingAndEnroll() async {
    _log('AEGIS_ONNX', 'stopRecordingAndEnroll start');
    try {
      final CapturedAudioPayload captured = await platformBridge
          .stopForegroundMicCapture();
      isRecordingSession = false;
      if (!captured.available || captured.wavBase64 == null) {
        _setVoiceStatus('NO_AUDIO');
        _log(
          'AEGIS_ONNX',
          'stopRecordingAndEnroll aborted: ${captured.errorMessage ?? 'NO_AUDIO'}',
          isError: true,
        );
        return null;
      }
      final List<double> monoSamples = decodeMono16kFromWavBase64(
        captured.wavBase64!,
      );

      final NativeInferenceResponse onDeviceEnroll = await platformBridge
          .runOnDeviceInference(
            modelId: 'ecapa_tdnn',
            mono16kSamples: monoSamples,
            enroll: true,
          );
      await platformBridge.releaseOnDeviceModels();

      final String? token = await _ensureBackendToken();
      if (token != null && backendApiClient != null) {
        final BackendEnrollResponse? res = await backendApiClient!.enrollVoice(
          bearerToken: token,
          consentGranted: voiceConsentGranted,
          audioBase64: captured.wavBase64!,
          phraseId: 'consent-${DateTime.now().millisecondsSinceEpoch}',
        );
        if (res != null && res.enrolledTemplateId != null) {
          enrolledProfile = VoiceProfileSummary(
            profileId: res.enrolledTemplateId!,
            enrolledAtUtc: DateTime.now().toUtc(),
            sampleCount: res.utteranceCount,
            modelVersion: res.modelVersion,
            encryptedAtRest: res.encryptedAtRest,
          );
          _setVoiceStatus(
            onDeviceEnroll.available
                ? 'ENROLL_BACKEND_LOCAL_OK'
                : 'ENROLL_BACKEND_OK',
          );
          _log(
            'AEGIS_ONNX',
            'stopRecordingAndEnroll success backend=${res.enrolledTemplateId} onDevice=${onDeviceEnroll.available}',
          );
          await _publishVoiceEnrollmentEvent(
            modelVersion: res.modelVersion,
            sampleCount: res.utteranceCount,
            localOnly: false,
          );
          return enrolledProfile;
        }
      }

      if (onDeviceEnroll.available) {
        enrolledProfile = VoiceProfileSummary(
          profileId: 'local-onnx-template',
          enrolledAtUtc: clock.nowUtc(),
          sampleCount: 1,
          modelVersion: '${onDeviceEnroll.modelVersion}-local-onnx-only',
          encryptedAtRest: true,
        );
        _setVoiceStatus('ENROLL_LOCAL_OK');
        _log('AEGIS_ONNX', 'stopRecordingAndEnroll success local-onnx-only');
        await _publishVoiceEnrollmentEvent(
          modelVersion: enrolledProfile!.modelVersion,
          sampleCount: 1,
          localOnly: true,
        );
        return enrolledProfile;
      }

      _setVoiceStatus('ENROLL_UNAVAILABLE');
      _log(
        'AEGIS_ONNX',
        'stopRecordingAndEnroll unavailable: backend and on-device ECAPA unavailable.',
        isError: true,
      );
      return null;
    } catch (err, st) {
      isRecordingSession = false;
      _log(
        'AEGIS_ONNX',
        'stopRecordingAndEnroll exception',
        isError: true,
        error: err,
        stackTrace: st,
      );
      _setVoiceStatus('ENROLL_ERROR');
      return null;
    }
  }

  Future<VoiceAnalysisReport?> stopRecordingAndVerify({
    bool financialAction = false,
    bool forceOnDevice = false,
  }) async {
    _log(
      'AEGIS_WHISPER',
      'stopRecordingAndVerify start forceOnDevice=$forceOnDevice financialAction=$financialAction',
    );
    try {
      final CapturedAudioPayload captured = await platformBridge
          .stopForegroundMicCapture();
      isRecordingSession = false;
      if (!captured.available || captured.wavBase64 == null) {
        _setVoiceStatus('NO_AUDIO');
        _log(
          'AEGIS_WHISPER',
          'stopRecordingAndVerify aborted: ${captured.errorMessage ?? 'NO_AUDIO'}',
          isError: true,
        );
        return null;
      }
      final List<double> monoSamples = decodeMono16kFromWavBase64(
        captured.wavBase64!,
      );

      if (!forceOnDevice &&
          backendApiClient != null &&
          enrolledProfile != null &&
          !enrolledProfile!.modelVersion.contains('local-onnx-only')) {
        final String? token = await _ensureBackendToken();
        if (token != null) {
          final VoiceAnalysisReport? report = await backendApiClient!
              .verifyVoice(
                bearerToken: token,
                consentGranted: voiceConsentGranted,
                audioBase64: captured.wavBase64!,
                enrolledTemplateId: enrolledProfile!.profileId,
                challengeId: activeChallenge?.challengeId,
                correlationId: 'mobile-${DateTime.now().millisecondsSinceEpoch}',
                financialAction: financialAction,
              );
          if (report != null) {
            lastVoiceReport = report;
            _setVoiceStatus(report.reasonCode);
            activeChallenge = null;
            await _ingestBackendVoiceReportAndFuse(report);
            _log(
              'AEGIS_WHISPER',
              'stopRecordingAndVerify backend completed liveness=${report.livenessStatus.wireValue}',
            );
            return report;
          }
          _log(
            'AEGIS_WHISPER',
            'Backend verifyVoice unreachable/null; falling back to offline ONNX (Whisper ASR unavailable offline).',
            isError: true,
          );
        } else {
          _log(
            'AEGIS_WHISPER',
            'Backend token unavailable; falling back to offline ONNX (Whisper ASR unavailable offline).',
            isError: true,
          );
        }
      } else {
        _log(
          'AEGIS_WHISPER',
          'Offline/on-device verify selected (forceOnDevice=$forceOnDevice profile=${enrolledProfile?.modelVersion}); no local Whisper ONNX asset packaged.',
        );
      }

      final VoiceAnalysisReport localReport = await runVoiceCheck(
        mono16kSamples: monoSamples,
        financialAction: financialAction,
      );
      _setVoiceStatus(localReport.reasonCode);
      return localReport;
    } catch (err, st) {
      isRecordingSession = false;
      _log(
        'AEGIS_WHISPER',
        'stopRecordingAndVerify exception',
        isError: true,
        error: err,
        stackTrace: st,
      );
      _setVoiceStatus('VERIFY_ERROR');
      return null;
    }
  }

  Future<void> _ingestBackendVoiceReportAndFuse(
    VoiceAnalysisReport report,
  ) async {
    final DateTime nowUtc = clock.nowUtc();
    final String corr = 'backend-voice-${nowUtc.millisecondsSinceEpoch}';
    _log('AEGIS_FUSION', 'ingesting backend voice report corr=$corr');
    try {
      await _publishSecurityEvent(
        SecurityEvent(
          eventId: _nextEventId('backend-aasist', nowUtc),
          eventType: EventType.audioAntiSpoof,
          sourceModule: 'aasist_backend',
          eventTimeUtc: nowUtc,
          ingestTimeUtc: nowUtc,
          confidence: report.spoofScore != null
              ? (1.0 - (0.5 - report.spoofScore!).abs()).clamp(0.0, 1.0)
              : null,
          riskScore: report.spoofScore?.clamp(0.0, 1.0),
          modelVersion: report.modelVersions['aasist'] ?? 'unavailable',
          status: report.spoofStatus,
          qualityStatus: report.qualityStatus,
          evidenceReference: 'backend-voice-verify',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: corr,
        ),
      );
      final double? spkRisk = report.speakerStatus == EventStatus.match
          ? 0.10
          : (report.speakerStatus == EventStatus.nonMatch
                ? 0.85
                : (report.speakerSimilarity != null ? 0.45 : null));
      await _publishSecurityEvent(
        SecurityEvent(
          eventId: _nextEventId('backend-ecapa', nowUtc),
          eventType: EventType.speakerVerification,
          sourceModule: 'ecapa_backend',
          eventTimeUtc: nowUtc,
          ingestTimeUtc: nowUtc,
          confidence: report.speakerSimilarity?.clamp(0.0, 1.0),
          riskScore: spkRisk,
          modelVersion: report.modelVersions['ecapa_tdnn'] ?? 'unavailable',
          status: report.speakerStatus,
          qualityStatus: report.qualityStatus,
          evidenceReference: 'backend-voice-verify',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: corr,
        ),
      );
      await _publishSecurityEvent(
        SecurityEvent(
          eventId: _nextEventId('backend-whisper', nowUtc),
          eventType: EventType.challengeLiveness,
          sourceModule: 'whisper_backend',
          eventTimeUtc: nowUtc,
          ingestTimeUtc: nowUtc,
          confidence: null,
          riskScore:
              (report.livenessStatus == EventStatus.failed ||
                  report.livenessStatus == EventStatus.expired)
              ? 0.80
              : (report.livenessStatus == EventStatus.passed ? 0.10 : null),
          modelVersion: report.modelVersions['asr'] ?? 'unavailable',
          status: report.livenessStatus,
          qualityStatus: report.qualityStatus,
          evidenceReference: 'backend-whisper-asr',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: corr,
        ),
      );
      timelineEvents = await fusionRepository.listRecentEvents();
      latestDecision = await fusionRepository.evaluateWindow(
        correlationId: corr,
      );
      if (latestDecision != null) {
        alertManager.processDecision(latestDecision!);
      }
      _log(
        'AEGIS_FUSION',
        'backend voice fusion done riskLevel=${latestDecision?.riskLevel.wireValue} score=${latestDecision?.aggregatedRiskScore}',
      );
    } catch (err, st) {
      _log(
        'AEGIS_FUSION',
        '_ingestBackendVoiceReportAndFuse exception',
        isError: true,
        error: err,
        stackTrace: st,
      );
    }
  }

  Future<NativeStepUpResponse> performBiometricStepUp() async {
    final NativeStepUpResponse res = await platformBridge.authenticateStepUp(
      localizedReason: strings.completeStepUpAction,
    );
    lastStepUpResponse = res;
    final DateTime nowUtc = clock.nowUtc();
    final bool unavailable =
        res.status == StepUpAuthStatus.hardwareUnavailable;
    final EventStatus evStatus = res.isApproved
        ? EventStatus.passed
        : (unavailable ? EventStatus.unavailable : EventStatus.failed);
    final double? risk = unavailable ? null : (res.isApproved ? 0.05 : 0.70);
    final double? conf = unavailable ? null : (res.isApproved ? 1.0 : 0.85);
    await _publishSecurityEvent(
      SecurityEvent(
        eventId: _nextEventId('stepup', nowUtc),
        eventType: EventType.userStepUp,
        sourceModule: res.factorType.trim().isNotEmpty
            ? res.factorType.trim().toLowerCase()
            : 'os_biometric_prompt',
        eventTimeUtc: nowUtc,
        ingestTimeUtc: nowUtc,
        confidence: conf,
        riskScore: risk,
        modelVersion: 'os-biometric-v1',
        status: evStatus,
        qualityStatus: QualityStatus.notApplicable,
        evidenceReference: SecurityEvent.safeEvidenceRef(
          'stepup:${res.status.wireValue}',
        ),
        privacyClassification: PrivacyClassification.pseudonymizedRisk,
        correlationId: 'local-stepup-${nowUtc.millisecondsSinceEpoch}',
      ),
    );
    timelineEvents = await fusionRepository.listRecentEvents();
    return res;
  }

  Future<void> completeOnboarding({
    required bool voiceConsent,
    required bool cloudConsent,
    bool deepUrlConsent = false,
  }) async {
    voiceConsentGranted = voiceConsent;
    cloudAnalysisConsent = cloudConsent;
    deepUrlInspectionConsent = cloudConsent && deepUrlConsent;
    onboardingCompleted = true;
    await _persistPreferences();
    await refreshDiagnostics();
  }

  Future<void> refreshDiagnostics() async {
    try {
      platformCapabilities = await platformBridge.getPlatformCapabilities();
      await platformBridge.setScreenProtection(
        enabled: screenProtectionEnabled,
      );
      await restorePersistedEnrollment();
      if (backendApiClient != null) {
        backendHealth = await backendApiClient!.fetchHealth();
      }
      timelineEvents = await fusionRepository.listRecentEvents();
      latestDecision = await fusionRepository.evaluateWindow();
      _log(
        'AEGIS_FUSION',
        'refreshDiagnostics complete events=${timelineEvents.length} risk=${latestDecision?.riskLevel.wireValue}',
      );
    } catch (err, st) {
      _log(
        'AEGIS_FUSION',
        'refreshDiagnostics exception',
        isError: true,
        error: err,
        stackTrace: st,
      );
    }
  }

  Future<void> _publishVoiceEnrollmentEvent({
    required String modelVersion,
    required int sampleCount,
    required bool localOnly,
  }) async {
    final DateTime nowUtc = clock.nowUtc();
    await _publishSecurityEvent(
      SecurityEvent(
        eventId: _nextEventId('enroll', nowUtc),
        eventType: EventType.userStepUp,
        sourceModule: 'voice_enrollment',
        eventTimeUtc: nowUtc,
        ingestTimeUtc: nowUtc,
        confidence: 1.0,
        riskScore: 0.0,
        modelVersion: modelVersion,
        status: EventStatus.passed,
        qualityStatus: QualityStatus.ok,
        evidenceReference: localOnly
            ? 'voice-enroll:local-keystore'
            : 'voice-enroll:backend-vault',
        privacyClassification: PrivacyClassification.internalMetadata,
        correlationId: 'enroll-${nowUtc.millisecondsSinceEpoch}',
        attributes: <String, Object?>{
          'sub_event': 'VOICE_ENROLLMENT',
          'modality_family': 'AUDIO',
          'sample_count': sampleCount,
          'local_only': localOnly,
        },
      ),
    );
    timelineEvents = await fusionRepository.listRecentEvents();
  }

  /// Runs on-device model availability check (never fabricates fake scores; AX-706 / AX-708).
  Future<VoiceAnalysisReport> runVoiceCheck({
    required List<double> mono16kSamples,
    bool financialAction = false,
    String? optionalTranscript,
    bool emitQualityEvent = false,
  }) async {
    _log(
      'AEGIS_WHISPER',
      'runVoiceCheck offline check: Whisper Tiny ASR requires backend/cloud (no local whisper ONNX model asset packaged); liveness marked UNAVAILABLE and step-up enforced.',
    );
    try {
      final PureDartAudioQualityResult qual =
          _audioQualityAnalyzer.analyzeSync(mono16kSamples);
      final AudioQualitySummary qualSummary = AudioQualitySummary(
        qualityStatus: qual.qualityStatus,
        durationSeconds: qual.durationSeconds,
        sampleRateHz: qual.sampleRateHz,
        channelCount: qual.channelCount,
        snrDb: qual.snrDb,
        clippingRatio: qual.clippingRatio,
        silenceRatio: qual.silenceRatio,
        reasons: qual.reasons,
      );

      final NativeInferenceResponse ecapa = await platformBridge
          .runOnDeviceInference(
            modelId: 'ecapa_tdnn',
            mono16kSamples: mono16kSamples,
          );
      final NativeInferenceResponse aasist = await platformBridge
          .runOnDeviceInference(
            modelId: 'aasist',
            mono16kSamples: mono16kSamples,
          );

      final EventStatus spkStatus = ecapa.available
          ? EventStatus.fromWire(ecapa.status)
          : EventStatus.modelUnavailable;
      final EventStatus spoofStatus = aasist.available
          ? EventStatus.fromWire(aasist.status)
          : EventStatus.modelUnavailable;

      final String speakerState;
      if (!ecapa.available) {
        speakerState = 'MODEL_UNAVAILABLE';
      } else if (qual.qualityStatus != QualityStatus.ok &&
          (qual.qualityStatus == QualityStatus.tooShort ||
              qual.qualityStatus == QualityStatus.silence)) {
        speakerState = 'INSUFFICIENT_AUDIO';
      } else if (spkStatus == EventStatus.uncertain && enrolledProfile == null) {
        speakerState = 'ENROLLMENT_REQUIRED';
      } else if (spkStatus == EventStatus.match) {
        speakerState = 'MATCH';
      } else if (spkStatus == EventStatus.nonMatch) {
        speakerState = 'NO_MATCH';
      } else {
        speakerState = spkStatus.wireValue;
      }

      ScamLanguageSummary? scamSummary;
      if (optionalTranscript != null && optionalTranscript.trim().isNotEmpty) {
        scamSummary = _arabicScamAnalyzer.analyze(optionalTranscript);
        lastScamLanguageSummary = scamSummary;
      }

      final String assessment;
      if (spoofStatus == EventStatus.spoofSuspected) {
        assessment = 'POTENTIAL_SPOOFING';
      } else if (spkStatus == EventStatus.nonMatch) {
        assessment = spoofStatus == EventStatus.genuine
            ? 'DIFFERENT_GENUINE_SPEAKER'
            : 'SPEAKER_IDENTITY_MISMATCH';
      } else if (scamSummary != null &&
          scamSummary.status == EventStatus.suspicious) {
        assessment = 'SUSPICIOUS_CONVERSATIONAL_LANGUAGE';
      } else if (speakerState == 'ENROLLMENT_REQUIRED') {
        assessment = 'MISSING_ENROLLMENT';
      } else if (!ecapa.available || !aasist.available) {
        assessment = 'MODEL_UNAVAILABLE';
      } else if (qual.qualityStatus != QualityStatus.ok) {
        assessment = 'LOW_QUALITY_AUDIO';
      } else {
        assessment = 'UNCERTAIN';
      }

      final bool stepUpRequired =
          financialAction ||
          !ecapa.available ||
          !aasist.available ||
          spoofStatus == EventStatus.spoofSuspected ||
          spkStatus != EventStatus.match ||
          true; // Liveness challenge is UNAVAILABLE offline; never allow silent pass without step-up.

      final String reasonCode = !ecapa.available || !aasist.available
          ? 'VOICE_CHECK_MODELS_UNAVAILABLE'
          : 'VOICE_CHECK_OFFLINE_UNAVAILABLE_LIVENESS';

      final VoiceAnalysisReport report = VoiceAnalysisReport(
        speakerStatus: spkStatus,
        speakerSimilarity: ecapa.score,
        spoofStatus: spoofStatus,
        spoofScore: aasist.score,
        livenessStatus: EventStatus.unavailable,
        qualityStatus: qual.qualityStatus,
        stepUpRequired: stepUpRequired,
        modelVersions: <String, String>{
          'ecapa_tdnn': ecapa.modelVersion,
          'aasist': aasist.modelVersion,
          'asr': 'unavailable_offline',
        },
        explanation: reasonCode,
        reasonCode: reasonCode,
        speakerState: speakerState,
        qualityDetails: qualSummary,
        scamIndicators: scamSummary,
        impersonationAssessment: assessment,
      );

      final DateTime nowUtc = clock.nowUtc();
      final String corr = 'local-voice-${nowUtc.millisecondsSinceEpoch}';
      _log(
        'AEGIS_FUSION',
        'runVoiceCheck ingest start corr=$corr ecapaAvail=${ecapa.available} aasistAvail=${aasist.available}',
      );

      if (emitQualityEvent) {
        final bool qOk = qual.qualityStatus == QualityStatus.ok;
        final bool qLimited = qual.qualityStatus == QualityStatus.degraded ||
            qual.qualityStatus == QualityStatus.lowSnr ||
            qual.qualityStatus == QualityStatus.clipping;
        await _publishSecurityEvent(
          SecurityEvent(
            eventId: _nextEventId('local-qual', nowUtc),
            eventType: EventType.audioQuality,
            sourceModule: 'audio_quality_analyzer_dart',
            eventTimeUtc: nowUtc,
            ingestTimeUtc: nowUtc,
            confidence: qOk ? 1.0 : (qLimited ? 0.85 : null),
            riskScore: qOk ? 0.0 : (qLimited ? 0.35 : null),
            modelVersion: 'dart-quality-v1',
            status: qOk
                ? EventStatus.available
                : (qLimited ? EventStatus.limited : EventStatus.unavailable),
            qualityStatus: qual.qualityStatus,
            evidenceReference: 'quality:${qual.qualityStatus.wireValue}',
            privacyClassification: PrivacyClassification.pseudonymizedRisk,
            correlationId: corr,
            attributes: <String, Object?>{
              'duration_seconds': qual.durationSeconds,
              'clipping_ratio': qual.clippingRatio,
              'silence_ratio': qual.silenceRatio,
              'snr_db': qual.snrDb,
            },
          ),
        );
      }

      await _publishSecurityEvent(
        SecurityEvent(
          eventId: _nextEventId('local-aasist', nowUtc),
          eventType: EventType.audioAntiSpoof,
          sourceModule: 'aasist_onnx_mobile',
          eventTimeUtc: nowUtc,
          ingestTimeUtc: nowUtc,
          confidence: (aasist.available && aasist.score != null)
              ? (1.0 - (0.5 - aasist.score!).abs()).clamp(0.0, 1.0)
              : null,
          riskScore: (aasist.available && aasist.score != null)
              ? aasist.score!.clamp(0.0, 1.0)
              : null,
          modelVersion: aasist.modelVersion,
          status: spoofStatus,
          qualityStatus: report.qualityStatus,
          evidenceReference: aasist.available
              ? 'on-device-onnx'
              : 'model-unavailable',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: corr,
        ),
      );
      await _publishSecurityEvent(
        SecurityEvent(
          eventId: _nextEventId('local-liveness', nowUtc),
          eventType: EventType.challengeLiveness,
          sourceModule: 'local_asr_unavailable',
          eventTimeUtc: nowUtc,
          ingestTimeUtc: nowUtc,
          confidence: null,
          riskScore: null,
          modelVersion: 'unavailable',
          status: EventStatus.unavailable,
          qualityStatus: report.qualityStatus,
          evidenceReference: 'offline-liveness-unavailable',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: corr,
        ),
      );
      final double? spkRisk = (ecapa.available && ecapa.score != null)
          ? (spkStatus == EventStatus.match
                ? 0.10
                : (spkStatus == EventStatus.nonMatch ? 0.85 : 0.45))
          : null;
      await _publishSecurityEvent(
        SecurityEvent(
          eventId: _nextEventId('local-ecapa', nowUtc),
          eventType: EventType.speakerVerification,
          sourceModule: 'ecapa_onnx_mobile',
          eventTimeUtc: nowUtc,
          ingestTimeUtc: nowUtc,
          confidence: ecapa.score?.clamp(0.0, 1.0),
          riskScore: spkRisk,
          modelVersion: ecapa.modelVersion,
          status: spkStatus,
          qualityStatus: report.qualityStatus,
          evidenceReference: ecapa.available
              ? 'on-device-onnx'
              : 'model-unavailable',
          privacyClassification: PrivacyClassification.pseudonymizedRisk,
          correlationId: corr,
        ),
      );

      if (scamSummary != null) {
        await _publishScamLanguageEvent(
          scamSummary,
          correlationId: corr,
          nowUtc: nowUtc,
        );
      }

      timelineEvents = await fusionRepository.listRecentEvents();
      latestDecision = await fusionRepository.evaluateWindow(
        correlationId: corr,
      );
      if (latestDecision != null) {
        alertManager.processDecision(latestDecision!);
      }
      _log(
        'AEGIS_FUSION',
        'runVoiceCheck fusion success riskLevel=${latestDecision?.riskLevel.wireValue} score=${latestDecision?.aggregatedRiskScore} action=${latestDecision?.recommendedAction.wireValue}',
      );

      lastVoiceReport = report;
      return report;
    } catch (err, st) {
      _log(
        'AEGIS_FUSION',
        'runVoiceCheck exception',
        isError: true,
        error: err,
        stackTrace: st,
      );
      rethrow;
    } finally {
      await platformBridge.releaseOnDeviceModels();
    }
  }

  /// Decodes user-selected PCM-16 WAV audio bytes in a background Isolate and runs full Phase 3 verification.
  Future<VoiceAnalysisReport> analyzeSelectedWavBytes(
    Uint8List wavBytes, {
    bool financialAction = false,
    String? optionalTranscript,
  }) async {
    final DecodedWavPcm16 decoded =
        await PureDartAudioQualityAnalyzer.parseWavBytesInIsolate(wavBytes);
    return runVoiceCheck(
      mono16kSamples: decoded.mono16kSamples,
      financialAction: financialAction,
      optionalTranscript: optionalTranscript,
      emitQualityEvent: true,
    );
  }

  /// Evaluates optional English / MSA / Egyptian Arabic transcript indicators without retaining transcript text.
  Future<ScamLanguageSummary> analyzeVoiceTranscriptIndicators(
    String transcript, {
    String? correlationId,
  }) async {
    final DateTime nowUtc = clock.nowUtc();
    final String corr =
        correlationId ?? 'scam-lang-${nowUtc.millisecondsSinceEpoch}';
    final ScamLanguageSummary summary = _arabicScamAnalyzer.analyze(transcript);
    lastScamLanguageSummary = summary;
    await _publishScamLanguageEvent(
      summary,
      correlationId: corr,
      nowUtc: nowUtc,
    );
    timelineEvents = await fusionRepository.listRecentEvents();
    latestDecision = await fusionRepository.evaluateWindow(correlationId: corr);
    if (latestDecision != null) {
      alertManager.processDecision(latestDecision!);
    }
    return summary;
  }

  Future<void> _publishScamLanguageEvent(
    ScamLanguageSummary summary, {
    required String correlationId,
    required DateTime nowUtc,
  }) async {
    await _publishSecurityEvent(
      SecurityEvent(
        eventId: _nextEventId('scam-lang', nowUtc),
        eventType: EventType.systemDiagnostic,
        sourceModule: 'arabic_scam_indicator_analyzer_dart',
        eventTimeUtc: nowUtc,
        ingestTimeUtc: nowUtc,
        confidence: summary.categories.isEmpty
            ? 1.0
            : math.min(0.90, math.max(0.40, summary.riskScore + 0.2)),
        riskScore: summary.riskScore,
        modelVersion: 'arabic-scam-rules-v1',
        status: summary.status,
        qualityStatus: QualityStatus.notApplicable,
        evidenceReference: SecurityEvent.safeEvidenceRef(
          'scam-lang:${summary.severity}:${summary.categories.join("+")}',
        ),
        privacyClassification: PrivacyClassification.sensitiveRedacted,
        correlationId: correlationId,
        attributes: <String, Object?>{
          'sub_event': 'SCAM_LANGUAGE_INDICATOR',
          'severity': summary.severity,
          'indicator_categories': summary.categories,
          'indicator_count': summary.categories.length,
        },
      ),
    );
  }

  /// Hybrid URL inspection: runs instant on-device classification first, notifies
  /// listeners via [onPreliminaryReport] immediately, then runs optional bounded
  /// cloud deep inspection and fuses both via HybridUrlRiskDecisionEngine.
  Future<UrlInspectionReport> inspectUrlLocally(
    String rawUrl, {
    UrlDetectionSource source = UrlDetectionSource.manualInput,
    bool checkRedirects = false,
    bool domainOnly = false,
    bool? allowOnlineDeepFetch,
    Duration? onlineTimeout,
    void Function(UrlInspectionReport preliminaryReport)? onPreliminaryReport,
  }) async {
    final bool effectiveDeepFetch =
        canRunDeepUrlInspection && (allowOnlineDeepFetch ?? deepUrlInspectionConsent);
    _log(
      'AEGIS_URL',
      'inspectUrlLocally start source=${source.wireValue} domainOnly=$domainOnly cloudConsent=$cloudAnalysisConsent deepConsent=$deepUrlInspectionConsent deepFetch=$effectiveDeepFetch',
    );
    try {
      final DateTime nowUtc = clock.nowUtc();
      final String candidate = source == UrlDetectionSource.androidActionSend
          ? AegisUrlNormalizer.extractUrlFromSharedText(rawUrl)
          : rawUrl.trim();
      final UrlNormalizationResult norm = AegisUrlNormalizer.normalizeAndValidate(
        candidate,
        domainOnly: domainOnly,
      );
      final UrlAnalysisScope scope =
          domainOnly ? UrlAnalysisScope.domainOnly : UrlAnalysisScope.fullUrl;

      late UrlInspectionReport report;
      String urlModelVersion = 'local-ssrf-guard-v1';

      if (!norm.isValid || norm.uri == null) {
        final bool isUnsupported = norm.errorCode == 'UNSUPPORTED_SCHEME';
        final HybridUrlFusionOutcome malformedOutcome =
            HybridUrlRiskDecisionEngine.decide(
          local: LocalUrlEvidence(
            decision: isUnsupported
                ? UrlDecisionState.malicious
                : UrlDecisionState.unknown,
            riskScore: 1.0,
            confidence: 1.0,
            indicators: <String>{...norm.indicators, 'UNSAFE_OR_MALFORMED_URL'}.toList(),
            parseRejected: true,
            unsupportedScheme: isUnsupported,
            reasonCode: 'URL_UNSAFE_OR_MALFORMED',
          ),
        );
        report = UrlInspectionReport(
          canonicalUrl: '',
          originalUrl: candidate,
          finalUrl: '',
          status: malformedOutcome.eventStatus,
          decision: malformedOutcome.decision,
          localDecision: malformedOutcome.localDecision,
          onlineStatus: OnlineInspectionStatus.notChecked,
          inspectionSource: 'local_static',
          riskTier: norm.isBlockedSsrf ? UrlRiskTier.highRisk : UrlRiskTier.error,
          riskScore: malformedOutcome.riskScore,
          confidence: malformedOutcome.confidence,
          indicators: malformedOutcome.indicators,
          redirectChain: const <String>[],
          explanation: 'URL_UNSAFE_OR_MALFORMED',
          reasonCode: 'URL_UNSAFE_OR_MALFORMED',
          reasonParams: <String, Object?>{'errorCode': norm.errorCode},
          analysisScope: scope,
          detectionSource: source,
          redirectAnalysisComplete: true,
          recommendedAction: RecommendedAction.blockLinkUntilConfirmed,
          timestampUtc: nowUtc,
        );
      } else if (norm.isBlockedSsrf) {
        final HybridUrlFusionOutcome ssrfOutcome =
            HybridUrlRiskDecisionEngine.decide(
          local: LocalUrlEvidence(
            decision: UrlDecisionState.malicious,
            riskScore: 1.0,
            confidence: 1.0,
            indicators: <String>{
              ...norm.indicators,
              'SSRF_PRIVATE_OR_METADATA_TARGET',
            }.toList(),
            ssrfBlocked: true,
            reasonCode: 'URL_SSRF_PRIVATE_TARGET',
          ),
        );
        report = UrlInspectionReport(
          canonicalUrl: norm.redactedDisplayUrl,
          originalUrl: candidate,
          finalUrl: norm.redactedDisplayUrl,
          status: ssrfOutcome.eventStatus,
          decision: ssrfOutcome.decision,
          localDecision: ssrfOutcome.localDecision,
          onlineStatus: OnlineInspectionStatus.notChecked,
          inspectionSource: 'local_static',
          riskTier: ssrfOutcome.riskTier,
          riskScore: ssrfOutcome.riskScore,
          confidence: ssrfOutcome.confidence,
          indicators: ssrfOutcome.indicators,
          redirectChain: <String>[norm.redactedDisplayUrl],
          explanation: ssrfOutcome.reasonCode,
          reasonCode: ssrfOutcome.reasonCode,
          reasonParams: <String, Object?>{'ssrfReason': norm.ssrfReason},
          analysisScope: scope,
          detectionSource: source,
          redirectAnalysisComplete: true,
          recommendedAction: RecommendedAction.blockLinkUntilConfirmed,
          timestampUtc: nowUtc,
        );
      } else {
        Uri targetUri = norm.uri!;
        String targetHost = norm.host;
        List<String> redirectChain = <String>[norm.redactedDisplayUrl];
        bool redirectComplete = false;
        bool execMimeDetected = false;
        final List<String> extraIndicators = <String>[...norm.indicators];

        if (checkRedirects && !domainOnly) {
          final UrlRedirectOutcome redir = await resolveUrlRedirectsSafely(
            norm.uri!,
            overrideResolver: redirectResolver,
          );
          if (redir.chain.isNotEmpty) {
            redirectChain = redir.chain;
          }
          if (redir.ssrfBlocked) {
            report = UrlInspectionReport(
              canonicalUrl: norm.redactedDisplayUrl,
              originalUrl: candidate,
              finalUrl: redirectChain.last,
              status: EventStatus.blocked,
              decision: UrlDecisionState.malicious,
              localDecision: UrlDecisionState.malicious,
              onlineStatus: OnlineInspectionStatus.notChecked,
              inspectionSource: 'local_static',
              riskTier: UrlRiskTier.highRisk,
              riskScore: 1.0,
              confidence: 1.0,
              indicators: <String>{
                ...extraIndicators,
                'SSRF_PRIVATE_OR_METADATA_TARGET',
                'REDIRECT_SSRF_BLOCKED',
              }.toList(),
              redirectChain: redirectChain,
              explanation: 'URL_SSRF_PRIVATE_TARGET',
              reasonCode: 'URL_SSRF_PRIVATE_TARGET',
              analysisScope: scope,
              detectionSource: source,
              redirectAnalysisComplete: false,
              recommendedAction: RecommendedAction.blockLinkUntilConfirmed,
              timestampUtc: nowUtc,
              isShortenedUrl: norm.isShortenedUrl,
            );
            return await _finalizeUrlInspection(report, candidate, urlModelVersion, nowUtc);
          }
          targetUri = redir.finalUri;
          final UrlNormalizationResult finalNorm =
              AegisUrlNormalizer.normalizeAndValidate(targetUri.toString());
          if (finalNorm.isValid && finalNorm.host.isNotEmpty) {
            targetHost = finalNorm.host;
          }
          redirectComplete = redir.complete;
          execMimeDetected = redir.executablePayloadDetected;
          if (execMimeDetected) {
            extraIndicators.add('EXECUTABLE_MIME_PAYLOAD');
          }
          if (!redirectComplete && redir.errorCode != null) {
            extraIndicators.add('REDIRECT_RESOLUTION_INCOMPLETE');
          }
        }

        if (norm.isShortenedUrl && !redirectComplete) {
          extraIndicators.add('UNEXPANDED_SHORT_URL');
        }
        if (domainOnly) {
          extraIndicators.add('DOMAIN_ONLY_INSPECTION');
        }

        // Phase 1: Local Instant Inspection (runs unconditionally, even offline)
        final DomainIntelMatch intelMatch = _domainIntel.lookup(targetHost);
        final String redactedFinal = AegisUrlNormalizer.redactSensitiveUri(targetUri);
        final String? rawAuthHost =
            (targetHost == norm.host && norm.unicodeHost.isNotEmpty)
                ? norm.unicodeHost
                : null;
        final UrlClassifierPrediction pred = _urlClassifier.predict(
          targetUri,
          redactedFinal,
          rawAuthorityHost: rawAuthHost,
        );
        urlModelVersion = pred.modelVersion;
        final bool isExec = execMimeDetected ||
            pred.indicators.contains('EXECUTABLE_PAYLOAD_LINK');
        final bool hasStructuralThreat = norm.mixedScriptHomograph ||
            pred.brandLookalike.isHomoglyphBrand ||
            pred.brandLookalike.isMixedScriptHomograph ||
            norm.isObfuscatedIp;
        final bool hasSubstantiveSignal = <String>{
          ...extraIndicators,
          ...pred.indicators,
        }.any(
          (String ind) =>
              ind != 'SUSPICIOUS_LEXICAL_TOKENS' &&
              ind != 'IDN_PUNYCODE_DOMAIN' &&
              ind != 'ML_URL_LEXICAL_THRESHOLD_EXCEEDED',
        );

        final bool isOfficialCleanDomain =
            pred.brandLookalike.isOfficialBrand &&
                !isExec &&
                !hasStructuralThreat &&
                !hasSubstantiveSignal;

        final bool hasHostDigits =
            targetHost.codeUnits.any((int c) => c >= 48 && c <= 57);
        final int regHyphens = '-'.allMatches(targetHost.split('.').first).length;
        final bool isLexicalKeywordOnlyHttps = targetUri.scheme == 'https' &&
            !norm.isShortenedUrl &&
            !hasSubstantiveSignal &&
            !pred.brandLookalike.detected &&
            !hasHostDigits &&
            regHyphens <= 1 &&
            !targetHost.endsWith('.invalid');

        final List<String> allLocalIndicators =
            (isOfficialCleanDomain || isLexicalKeywordOnlyHttps)
                ? <String>[]
                : <String>{
                    ...extraIndicators,
                    for (final String ind in pred.indicators)
                      if ((ind != 'SUSPICIOUS_LEXICAL_TOKENS' &&
                              ind != 'ML_URL_LEXICAL_THRESHOLD_EXCEEDED') ||
                          hasSubstantiveSignal ||
                          pred.exceedsThreshold)
                        ind,
                    if (intelMatch.isMalicious) 'THREAT_INTEL_DOMAIN_MATCH',
                  }.toList();

        final UrlDecisionState localDecision;
        final double localScore;
        final double? localConfidence;
        final String localReasonCode;
        final bool localAllowlist = intelMatch.isAllowlistedClean;

        if (intelMatch.isMalicious) {
          localDecision = UrlDecisionState.malicious;
          localScore = math.max(pred.probability, 0.92);
          localConfidence = intelMatch.confidence;
          localReasonCode = 'URL_DOMAIN_INTEL_MATCH';
        } else if (intelMatch.isAllowlistedClean) {
          localDecision = UrlDecisionState.safe;
          localScore = pred.probability;
          localConfidence = intelMatch.confidence;
          localReasonCode = 'URL_ALLOWLIST_VERIFIED';
        } else if (isOfficialCleanDomain || isLexicalKeywordOnlyHttps) {
          localDecision = UrlDecisionState.unknown;
          final double margin = pred.threshold > 0
              ? (pred.probability / pred.threshold).clamp(0.0, 0.99)
              : pred.probability.clamp(0.0, 0.99);
          localScore = double.parse((margin * 0.22).toStringAsFixed(6));
          localConfidence = null;
          localReasonCode = 'URL_ML_UNVERIFIED';
        } else if (pred.brandLookalike.detected) {
          final bool isBrandHighRisk = hasStructuralThreat ||
              isExec ||
              pred.isHighRiskTld ||
              pred.indicators.contains('EMBEDDED_USERINFO');
          if (isBrandHighRisk) {
            localDecision = UrlDecisionState.malicious;
            final double floor = (pred.brandLookalike.isHomoglyphBrand ||
                    norm.mixedScriptHomograph ||
                    isExec ||
                    norm.isObfuscatedIp)
                ? 0.92
                : 0.82;
            localScore = double.parse(
              math.max(floor, pred.probability).toStringAsFixed(6),
            );
            localConfidence = localScore;
            localReasonCode = (pred.brandLookalike.isHomoglyphBrand ||
                    norm.mixedScriptHomograph)
                ? 'URL_HOMOGLYPH_BRAND_SPOOF'
                : 'URL_BRAND_TYPOSQUAT';
          } else {
            localDecision = UrlDecisionState.suspicious;
            localScore = double.parse(
              pred.probability.clamp(0.45, 0.62).toStringAsFixed(6),
            );
            localConfidence = localScore;
            localReasonCode = 'URL_BRAND_TYPOSQUAT';
          }
        } else if (isExec || hasStructuralThreat || pred.probability >= 0.85) {
          localDecision = UrlDecisionState.malicious;
          localScore = (isExec || hasStructuralThreat)
              ? math.max(0.90, pred.probability)
              : pred.probability;
          localConfidence = localScore;
          localReasonCode = 'URL_ML_FLAGGED';
        } else if (pred.exceedsThreshold ||
            (norm.isShortenedUrl && !redirectComplete)) {
          localDecision = UrlDecisionState.suspicious;
          localScore = pred.exceedsThreshold
              ? pred.probability
              : math.max(pred.probability, 0.55);
          localConfidence = pred.exceedsThreshold ? pred.probability : null;
          localReasonCode = norm.isShortenedUrl && !pred.exceedsThreshold
              ? 'URL_SHORTENER_UNEXPANDED'
              : 'URL_ML_FLAGGED';
        } else {
          localDecision = UrlDecisionState.unknown;
          final double margin = pred.threshold > 0
              ? (pred.probability / pred.threshold).clamp(0.0, 0.99)
              : pred.probability.clamp(0.0, 0.99);
          if (!hasSubstantiveSignal) {
            localScore = double.parse((margin * 0.22).toStringAsFixed(6));
            localConfidence = null;
          } else {
            localScore = double.parse((0.35 + margin * 0.19).toStringAsFixed(6));
            localConfidence = 0.50;
          }
          localReasonCode = 'URL_ML_UNVERIFIED';
        }

        final LocalUrlEvidence localEvidence = LocalUrlEvidence(
          decision: localDecision,
          riskScore: localScore,
          confidence: localConfidence,
          indicators: allLocalIndicators,
          allowlistVerified: localAllowlist,
          isShortener: norm.isShortenedUrl,
          reasonCode: localReasonCode,
        );

        final HybridUrlFusionOutcome localOnlyOutcome =
            HybridUrlRiskDecisionEngine.decide(local: localEvidence);

        final bool willRunOnline =
            cloudAnalysisConsent && backendApiClient != null && !domainOnly;

        final Map<String, Object?> baseParams = <String, Object?>{
          'model': pred.modelVersion,
          'score': localOnlyOutcome.riskScore,
          'rawProbability': pred.probability,
          'threshold': pred.threshold,
          'scope': scope.wireValue,
          if (intelMatch.matchedDomain != null)
            'matchedDomain': intelMatch.matchedDomain,
          if (pred.brandLookalike.matchedBrand != null)
            'brand': pred.brandLookalike.matchedBrand,
          if (pred.brandLookalike.mechanism != null)
            'mechanism': pred.brandLookalike.mechanism,
        };

        final UrlInspectionReport preliminaryReport = UrlInspectionReport(
          canonicalUrl: norm.redactedDisplayUrl,
          originalUrl: candidate,
          finalUrl: redactedFinal,
          status: localOnlyOutcome.eventStatus,
          decision: localOnlyOutcome.decision,
          localDecision: localEvidence.decision,
          onlineStatus: OnlineInspectionStatus.notChecked,
          isOnlineInspectionInProgress: willRunOnline,
          localInspectionComplete: true,
          inspectionSource: 'local_static',
          riskTier: localOnlyOutcome.riskTier,
          riskScore: localOnlyOutcome.riskScore,
          confidence: localOnlyOutcome.confidence,
          indicators: localOnlyOutcome.indicators,
          redirectChain: redirectChain,
          explanation: localOnlyOutcome.reasonCode,
          reasonCode: localOnlyOutcome.reasonCode,
          reasonParams: baseParams,
          analysisScope: scope,
          detectionSource: source,
          redirectAnalysisComplete: redirectComplete,
          recommendedAction: localOnlyOutcome.recommendedAction,
          timestampUtc: nowUtc,
          isShortenedUrl: norm.isShortenedUrl,
        );

        _log(
          'AEGIS_URL',
          'Layer 2 classifier model=${pred.modelVersion} rawProb=${pred.probability} calibrated=${localOnlyOutcome.riskScore} thr=${pred.threshold} decision=${localOnlyOutcome.decision.wireValue} status=${localOnlyOutcome.eventStatus.wireValue} tier=${localOnlyOutcome.riskTier.wireValue} scope=${scope.wireValue}',
        );

        if (!willRunOnline) {
          report = preliminaryReport;
        } else {
          // Immediately surface preliminary local verdict before starting non-blocking online deep fetch.
          lastUrlReport = preliminaryReport;
          onPreliminaryReport?.call(preliminaryReport);

          UrlInspectionReport? cloudReport;
          bool onlineTimedOutOrFailed = false;
          Object? onlineException;
          final Duration inspectDeadline = BackendApiClient.clampTimeout(
            onlineTimeout ??
                (effectiveDeepFetch
                    ? backendApiClient!.deepUrlInspectTimeout
                    : backendApiClient!.urlInspectTimeout),
          );
          try {
            // Separate auth deadline (backendApiClient.authTimeout) from URL inspection budget.
            final String? token = await _ensureBackendToken();
            if (token != null) {
              cloudReport = await backendApiClient!
                  .inspectUrl(
                    bearerToken: token,
                    rawUrl: norm.redactedDisplayUrl,
                    allowSandboxFetch: effectiveDeepFetch,
                    correlationId: 'mobile-url-${nowUtc.millisecondsSinceEpoch}',
                    localDecision: localEvidence.decision,
                    localRiskScore: localEvidence.riskScore,
                    localIndicators: localEvidence.indicators,
                    timeout: inspectDeadline,
                  )
                  .then<UrlInspectionReport?>((UrlInspectionReport? r) => r)
                  .timeout(inspectDeadline, onTimeout: () => null);
            } else {
              onlineTimedOutOrFailed = true;
            }
          } catch (err) {
            onlineException = err;
            onlineTimedOutOrFailed = true;
          }

          if (cloudReport == null || onlineTimedOutOrFailed) {
            _log(
              'AEGIS_URL',
              'Cloud URL backend unavailable/timed out; preserving local decision=${localEvidence.decision.wireValue}.',
              isError: true,
              error: onlineException,
            );
            const OnlineUrlEvidence unavailEv = OnlineUrlEvidence(
              status: OnlineInspectionStatus.unavailable,
              indicators: <String>['ONLINE_INSPECTION_UNAVAILABLE'],
            );
            final HybridUrlFusionOutcome fusedUnavail =
                HybridUrlRiskDecisionEngine.decide(
              local: localEvidence,
              online: unavailEv,
            );
            report = UrlInspectionReport(
              canonicalUrl: norm.redactedDisplayUrl,
              originalUrl: candidate,
              finalUrl: redactedFinal,
              status: fusedUnavail.eventStatus,
              decision: fusedUnavail.decision,
              localDecision: localEvidence.decision,
              onlineDecision: null,
              onlineStatus: OnlineInspectionStatus.unavailable,
              isOnlineInspectionInProgress: false,
              localInspectionComplete: true,
              inspectionSource: 'hybrid_fallback_local',
              riskTier: fusedUnavail.riskTier,
              riskScore: fusedUnavail.riskScore,
              confidence: fusedUnavail.confidence,
              indicators: fusedUnavail.indicators,
              redirectChain: redirectChain,
              explanation: fusedUnavail.reasonCode,
              reasonCode: fusedUnavail.reasonCode,
              reasonParams: baseParams,
              analysisScope: scope,
              detectionSource: source,
              redirectAnalysisComplete: redirectComplete,
              recommendedAction: fusedUnavail.recommendedAction,
              timestampUtc: nowUtc,
              isShortenedUrl: norm.isShortenedUrl,
            );
          } else {
            final bool hasAllowlistIndicator = cloudReport.indicators.any(
              (String i) =>
                  i == 'THREAT_INTEL_ALLOWLIST' ||
                  i.startsWith('THREAT_INTEL_ALLOWLIST:'),
            );
            final bool hasVerifiedCleanProvider =
                cloudReport.providerStatuses.any((Map<String, Object?> p) {
              final String s =
                  (p['status'] ?? '').toString().trim().toLowerCase();
              final String v =
                  (p['verdict'] ?? '').toString().trim().toUpperCase();
              return s == 'checked' && v == 'CLEAN';
            });
            final bool providerHasFailure =
                cloudReport.providerStatuses.any((Map<String, Object?> p) {
              final String s =
                  (p['status'] ?? '').toString().trim().toLowerCase();
              final String v =
                  (p['verdict'] ?? '').toString().trim().toUpperCase();
              return s == 'unavailable' || v == 'LOOKUP_FAILED';
            });
            final bool providerHasNonClean =
                cloudReport.providerStatuses.any((Map<String, Object?> p) {
              final String s =
                  (p['status'] ?? '').toString().trim().toLowerCase();
              final String v =
                  (p['verdict'] ?? '').toString().trim().toUpperCase();
              return s == 'inconclusive' ||
                  v == 'UNKNOWN' ||
                  v == 'MALICIOUS' ||
                  v == 'SUSPICIOUS';
            });
            final bool hasOnlyCleanIndicators = cloudReport.indicators.every(
              (String i) =>
                  i == 'THREAT_INTEL_ALLOWLIST' ||
                  i.startsWith('THREAT_INTEL_ALLOWLIST:'),
            );
            // Positive SAFE verification requires explicit allowlist/CLEAN provenance;
            // empty indicators never promote UNKNOWN -> SAFE.
            final bool onlineAllowlistClean =
                cloudReport.decision == UrlDecisionState.safe &&
                    cloudReport.status == EventStatus.benign &&
                    cloudReport.onlineStatus == OnlineInspectionStatus.checked &&
                    (hasVerifiedCleanProvider || hasAllowlistIndicator) &&
                    hasOnlyCleanIndicators &&
                    !providerHasFailure &&
                    !providerHasNonClean &&
                    cloudReport.reasonParams['redirectLoop'] != true;

            final OnlineInspectionStatus effOnlineStatus =
                (cloudReport.decision == UrlDecisionState.safe &&
                        cloudReport.onlineStatus ==
                            OnlineInspectionStatus.checked &&
                        !onlineAllowlistClean)
                    ? OnlineInspectionStatus.inconclusive
                    : cloudReport.onlineStatus;
            final UrlDecisionState? effOnlineDecision =
                (cloudReport.decision == UrlDecisionState.safe &&
                        (!onlineAllowlistClean ||
                            effOnlineStatus != OnlineInspectionStatus.checked))
                    ? UrlDecisionState.unknown
                    : cloudReport.decision;

            final OnlineUrlEvidence onlineEv = OnlineUrlEvidence(
              status: effOnlineStatus,
              decision: effOnlineDecision,
              riskScore: cloudReport.riskScore,
              confidence: cloudReport.confidence ??
                  (cloudReport.riskScore != null
                      ? math.max(
                          cloudReport.riskScore!,
                          1.0 - cloudReport.riskScore!,
                        )
                      : null),
              indicators: cloudReport.indicators,
              redirectChain: cloudReport.redirectChain,
              redirectSsrfBlocked:
                  cloudReport.status == EventStatus.blocked ||
                      cloudReport.indicators.contains('SSRF_REDIRECT_BLOCKED'),
              redirectLoopDetected:
                  cloudReport.reasonParams['redirectLoop'] == true ||
                      cloudReport.indicators.contains('REDIRECT_LOOP_DETECTED'),
              truncatedRedirects:
                  cloudReport.indicators.contains('EXCESSIVE_REDIRECT_CHAIN'),
              redirectFetchError:
                  cloudReport.indicators.contains('REDIRECT_FETCH_INCOMPLETE'),
              executableMimeDetected:
                  cloudReport.indicators.contains('EXECUTABLE_MIME_PAYLOAD'),
              sandboxCredentialForm:
                  cloudReport.indicators.contains('SANDBOX_CREDENTIAL_FORM_DETECTED'),
              sandboxExecutableArtifact: cloudReport.indicators
                  .contains('SANDBOX_EXECUTABLE_ARTIFACT_DETECTED'),
              sandboxFailed:
                  cloudReport.indicators.contains('SANDBOX_FETCH_FAILED'),
              threatIntelClean: onlineAllowlistClean,
              threatIntelMalicious:
                  effOnlineDecision == UrlDecisionState.malicious ||
                      cloudReport.indicators
                          .any((String i) => i.startsWith('THREAT_INTEL_MALICIOUS:')),
              threatIntelSuspicious:
                  effOnlineDecision == UrlDecisionState.suspicious ||
                      cloudReport.indicators
                          .any((String i) => i.startsWith('THREAT_INTEL_SUSPICIOUS:')),
              threatIntelHasFailure: providerHasFailure ||
                  cloudReport.indicators.contains('ONLINE_INSPECTION_UNAVAILABLE'),
              providerStatuses: cloudReport.providerStatuses,
              reasonCode: cloudReport.reasonCode,
              explanation: cloudReport.explanation,
              cacheHit: cloudReport.cacheHit,
            );
            final HybridUrlFusionOutcome fused =
                HybridUrlRiskDecisionEngine.decide(
              local: localEvidence,
              online: onlineEv,
            );
            report = UrlInspectionReport(
              canonicalUrl: cloudReport.canonicalUrl.isNotEmpty
                  ? cloudReport.canonicalUrl
                  : norm.redactedDisplayUrl,
              originalUrl: candidate,
              finalUrl: cloudReport.redirectChain.isNotEmpty
                  ? cloudReport.redirectChain.last
                  : redactedFinal,
              status: fused.eventStatus,
              decision: fused.decision,
              localDecision: fused.localDecision,
              onlineDecision: fused.onlineDecision,
              onlineStatus: fused.onlineStatus,
              isOnlineInspectionInProgress: false,
              localInspectionComplete: true,
              inspectionSource: cloudReport.inspectionSource,
              providerStatuses: cloudReport.providerStatuses,
              cacheHit: cloudReport.cacheHit,
              riskTier: fused.riskTier,
              riskScore: fused.riskScore,
              confidence: fused.confidence,
              indicators: fused.indicators,
              redirectChain: cloudReport.redirectChain.isNotEmpty
                  ? cloudReport.redirectChain
                  : redirectChain,
              explanation: cloudReport.explanation.isNotEmpty
                  ? cloudReport.explanation
                  : fused.reasonCode,
              reasonCode: fused.reasonCode,
              reasonParams: <String, Object?>{
                ...baseParams,
                ...cloudReport.reasonParams,
                'onlineStatus': fused.onlineStatus.wireValue,
              },
              analysisScope: scope,
              detectionSource: source,
              redirectAnalysisComplete:
                  cloudReport.redirectChain.length > 1 || redirectComplete,
              recommendedAction: fused.recommendedAction,
              timestampUtc: nowUtc,
              isShortenedUrl: norm.isShortenedUrl,
            );
            urlModelVersion = cloudReport.inspectionSource.isNotEmpty
                ? cloudReport.inspectionSource
                : 'backend-url-inspector';
          }
        }
      }

      return await _finalizeUrlInspection(report, candidate, urlModelVersion, nowUtc);
    } catch (err, st) {
      _log(
        'AEGIS_URL',
        'inspectUrlLocally exception',
        isError: true,
        error: err,
        stackTrace: st,
      );
      rethrow;
    }
  }

  Future<UrlInspectionReport> _finalizeUrlInspection(
    UrlInspectionReport report,
    String candidate,
    String modelVersion,
    DateTime nowUtc,
  ) async {
    lastUrlReport = report;
    _log(
      'AEGIS_URL',
      'inspectUrlLocally complete status=${report.status.wireValue} tier=${report.riskTier.wireValue} risk=${report.riskScore} scope=${report.analysisScope.wireValue} indicators=${report.indicators}',
    );

    final String displayTarget =
        report.canonicalUrl.isNotEmpty ? report.canonicalUrl : candidate;
    final bool isBlockedOrHigh =
        report.status == EventStatus.blocked || report.riskTier == UrlRiskTier.highRisk;
    final bool isWarning =
        report.riskTier == UrlRiskTier.suspicious || report.riskTier == UrlRiskTier.error;
    if (isBlockedOrHigh) {
      blockedDestinationsCount++;
      lastDetectedThreatTarget = displayTarget;
    } else if (isWarning) {
      warningDestinationsCount++;
      lastDetectedThreatTarget = displayTarget;
    }

    _recordProtectionEvent(
      UrlProtectionEvent(
        eventId: 'prot-${nowUtc.microsecondsSinceEpoch}',
        timestampUtc: nowUtc,
        target: displayTarget,
        normalizedUrl: report.canonicalUrl,
        riskTier: report.riskTier,
        status: report.status,
        decision: report.decision,
        onlineStatus: report.onlineStatus,
        source: report.detectionSource,
        analysisScope: report.analysisScope,
        blocked: isBlockedOrHigh,
        userAction: report.userAction,
        reasonCode: report.reasonCode,
        indicators: report.indicators,
      ),
    );

    final String corr = 'local-url-${nowUtc.millisecondsSinceEpoch}';
    await _publishSecurityEvent(
      SecurityEvent(
        eventId: _nextEventId('local-url', nowUtc),
        eventType: EventType.urlInspection,
        sourceModule: report.detectionSource == UrlDetectionSource.localVpnDns ||
                report.detectionSource == UrlDetectionSource.localVpnSni
            ? 'android_vpn_domain_inspector'
            : 'mobile_url_classifier',
        eventTimeUtc: nowUtc,
        ingestTimeUtc: nowUtc,
        confidence: report.confidence,
        riskScore: report.riskScore,
        modelVersion: modelVersion,
        status: report.status,
        qualityStatus: QualityStatus.notApplicable,
        evidenceReference: SecurityEvent.safeEvidenceRef(displayTarget),
        privacyClassification: PrivacyClassification.pseudonymizedRisk,
        correlationId: corr,
        attributes: <String, Object?>{
          'url_decision': report.decision.wireValue,
          'local_decision': report.localDecision.wireValue,
          'online_status': report.onlineStatus.wireValue,
          'inspection_source': report.inspectionSource,
          'reason_code': report.reasonCode,
          'analysis_scope': report.analysisScope.wireValue,
          'detection_source': report.detectionSource.wireValue,
          'risk_tier': report.riskTier.wireValue,
          'redirect_complete': report.redirectAnalysisComplete,
          'indicator_count': report.indicators.length,
          if (report.reasonParams.containsKey('rawProbability'))
            'raw_probability': report.reasonParams['rawProbability'],
        },
      ),
    );
    timelineEvents = await fusionRepository.listRecentEvents();
    latestDecision = await fusionRepository.evaluateWindow(
      correlationId: corr,
    );
    if (latestDecision != null) {
      alertManager.processDecision(latestDecision!);
    }
    _log(
      'AEGIS_FUSION',
      'inspectUrlLocally fusion updated riskLevel=${latestDecision?.riskLevel.wireValue} score=${latestDecision?.aggregatedRiskScore}',
    );
    return report;
  }

  void _recordProtectionEvent(UrlProtectionEvent ev) {
    final String dedupeKey = '${ev.source.wireValue}|${ev.target}|${ev.status.wireValue}';
    final DateTime? prev = _recentUrlEventDedupe[dedupeKey];
    if (prev != null && ev.timestampUtc.difference(prev).inSeconds < 2) {
      return;
    }
    _recentUrlEventDedupe[dedupeKey] = ev.timestampUtc;
    if (_recentUrlEventDedupe.length > 128) {
      _recentUrlEventDedupe.clear();
    }
    protectionEvents.insert(0, ev);
    if (protectionEvents.length > maxProtectionEvents) {
      protectionEvents.removeRange(maxProtectionEvents, protectionEvents.length);
    }
  }

  /// Processes an incoming Android ACTION_SEND / ACTION_VIEW link strictly under CONFIRM policy (never auto-opens).
  Future<UrlInspectionReport> handleIncomingUrlIntent(
    IncomingUrlPayload payload, {
    bool checkRedirects = true,
  }) async {
    _log(
      'AEGIS_LINK',
      'handleIncomingUrlIntent source=${payload.source.wireValue}',
    );
    final UrlInspectionReport report = await inspectUrlLocally(
      payload.rawUrl,
      source: payload.source,
      checkRedirects: checkRedirects,
    );
    pendingConfirmationReport = report;
    return report;
  }

  /// Records user decision on the Warning / Confirmation screen; only opens external browser on explicit CONTINUE_ANYWAY for valid http/https links.
  Future<bool> confirmPendingUrlAction(UrlConfirmationAction decision) async {
    final UrlInspectionReport? current = pendingConfirmationReport;
    if (current == null) return false;
    final UrlInspectionReport updated = current.copyWith(userAction: decision);
    lastUrlReport = updated;
    pendingConfirmationReport = null;

    final String targetToOpen =
        updated.finalUrl.isNotEmpty ? updated.finalUrl : updated.canonicalUrl;
    _log(
      'AEGIS_LINK',
      'confirmPendingUrlAction decision=${decision.wireValue} status=${updated.status.wireValue} tier=${updated.riskTier.wireValue}',
    );

    final DateTime nowUtc = clock.nowUtc();
    _recordProtectionEvent(
      UrlProtectionEvent(
        eventId: 'decision-${nowUtc.microsecondsSinceEpoch}',
        timestampUtc: nowUtc,
        target: updated.canonicalUrl.isNotEmpty
            ? updated.canonicalUrl
            : updated.originalUrl,
        normalizedUrl: updated.canonicalUrl,
        riskTier: updated.riskTier,
        status: updated.status,
        source: updated.detectionSource,
        analysisScope: updated.analysisScope,
        blocked: decision != UrlConfirmationAction.continueAnyway,
        userAction: decision,
        reasonCode: decision == UrlConfirmationAction.continueAnyway
            ? 'URL_USER_CONFIRMED_CONTINUE'
            : 'URL_USER_BLOCKED_BACK',
        indicators: updated.indicators,
      ),
    );

    if (decision == UrlConfirmationAction.continueAnyway &&
        updated.riskTier != UrlRiskTier.error &&
        updated.status != EventStatus.blocked &&
        targetToOpen.isNotEmpty) {
      return platformBridge.openUrlInExternalBrowser(url: targetToOpen);
    }
    return false;
  }

  Future<VpnStatusPayload> refreshVpnStatus() async {
    vpnStatus = await platformBridge.getVpnStatus();
    return vpnStatus;
  }

  Future<VpnStatusPayload> startLocalVpnProtection() async {
    _log('AEGIS_VPN', 'startLocalVpnProtection consent=$vpnConsentExplained');
    await syncVpnBlocklist();
    final bool consentOk = await platformBridge.requestVpnConsent();
    if (!consentOk) {
      vpnStatus = await platformBridge.getVpnStatus();
      _log('AEGIS_VPN', 'VPN consent denied or unavailable status=${vpnStatus.status.wireValue}');
      return vpnStatus;
    }
    vpnStatus = await platformBridge.startLocalVpn();
    _log('AEGIS_VPN', 'startLocalVpn result status=${vpnStatus.status.wireValue} otherVpn=${vpnStatus.otherVpnActive}');
    return vpnStatus;
  }

  Future<VpnStatusPayload> stopLocalVpnProtection() async {
    _log('AEGIS_VPN', 'stopLocalVpnProtection requested');
    vpnStatus = await platformBridge.stopLocalVpn();
    return vpnStatus;
  }

  Future<bool> syncVpnBlocklist() async {
    final List<String> domains = _domainIntel.exportMaliciousDomains();
    return platformBridge.updateVpnBlocklist(domains: domains);
  }

  Future<void> handleVpnNativeEvent(Map<String, Object?> payload) async {
    final String kind = (payload['kind'] ?? 'status').toString();
    if (kind == 'status') {
      vpnStatus = VpnStatusPayload.fromWire(payload);
      return;
    }
    if (kind == 'domain_event') {
      final String domain = (payload['domain'] ?? '').toString().trim();
      if (domain.isEmpty) return;
      final String srcWire = (payload['source'] ?? 'LOCAL_VPN_DNS').toString();
      final UrlDetectionSource src = srcWire == 'LOCAL_VPN_SNI'
          ? UrlDetectionSource.localVpnSni
          : (srcWire == 'LOCAL_VPN_IP'
                ? UrlDetectionSource.localVpnIp
                : UrlDetectionSource.localVpnDns);
      await inspectUrlLocally(
        domain,
        source: src,
        checkRedirects: false,
        domainOnly: true,
      );
      vpnStatus = await platformBridge.getVpnStatus();
    }
  }

  /// User-controlled deletion of enrolled voice profile and local timeline data (AX-711).
  Future<void> deleteAllLocalData() async {
    try {
      if (_backendSessionToken != null && backendApiClient != null) {
        await backendApiClient!.deleteProfile(
          bearerToken: _backendSessionToken!,
        );
      }
      await platformBridge.deleteSecretKey(keyId: 'aegis_voice_template_key');
      await platformBridge.deleteSecretKey(keyId: 'local_ecapa_template');
      await fusionRepository.clearLocalEvents();
      eventBus.clear();
      alertManager.clear();
      enrolledProfile = null;
      lastVoiceReport = null;
      lastScamLanguageSummary = null;
      lastUrlReport = null;
      pendingConfirmationReport = null;
      lastDetectedThreatTarget = null;
      blockedDestinationsCount = 0;
      warningDestinationsCount = 0;
      protectionEvents.clear();
      _recentUrlEventDedupe.clear();
      activeChallenge = null;
      lastStepUpResponse = null;
      lastVoiceStatusMessage = null;
      timelineEvents = <SecurityEvent>[];
      latestDecision = await fusionRepository.evaluateWindow();
      _log(
        'AEGIS_FUSION',
        'deleteAllLocalData complete; local events and keys cleared.',
      );
    } catch (err, st) {
      _log(
        'AEGIS_FUSION',
        'deleteAllLocalData exception',
        isError: true,
        error: err,
        stackTrace: st,
      );
      rethrow;
    }
  }
}
