import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import '../core/l10n/app_localizations.dart';
import '../core/platform/aegis_platform_bridge.dart';
import '../data/domain_intel.dart';
import '../data/repositories/backend_api_client.dart';
import '../data/url_classifier.dart';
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
    this.locale = AegisLocale.en,
    this.useArabicIndicDigits = false,
  }) : _urlClassifier = urlClassifier ?? PureDartUrlClassifier(),
       _domainIntel = domainIntel ?? LocalDomainIntelligence();

  final RiskFusionRepository fusionRepository;
  final NativePlatformBridge platformBridge;
  final BackendApiClient? backendApiClient;
  PureDartUrlClassifier _urlClassifier;
  LocalDomainIntelligence _domainIntel;
  final RedirectResolverFn? redirectResolver;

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
  bool microphonePermissionGranted = false;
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

  Future<void> setLocale(AegisLocale target) async {
    locale = target;
    await platformBridge.savePreferences(
      localeCode: locale.languageCode,
      useArabicIndicDigits: useArabicIndicDigits,
    );
  }

  Future<void> toggleLocale() async {
    await setLocale(
      locale == AegisLocale.en ? AegisLocale.ar : AegisLocale.en,
    );
  }

  Future<void> setArabicIndicDigits(bool enabled) async {
    useArabicIndicDigits = enabled;
    await platformBridge.savePreferences(
      localeCode: locale.languageCode,
      useArabicIndicDigits: useArabicIndicDigits,
    );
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
          return enrolledProfile;
        }
      }

      if (onDeviceEnroll.available) {
        enrolledProfile = VoiceProfileSummary(
          profileId: 'local-onnx-template',
          enrolledAtUtc: DateTime.now().toUtc(),
          sampleCount: 1,
          modelVersion: '${onDeviceEnroll.modelVersion}-local-onnx-only',
          encryptedAtRest: true,
        );
        _setVoiceStatus('ENROLL_LOCAL_OK');
        _log('AEGIS_ONNX', 'stopRecordingAndEnroll success local-onnx-only');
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
    final DateTime nowUtc = DateTime.now().toUtc();
    final String corr = 'backend-voice-${nowUtc.millisecondsSinceEpoch}';
    _log('AEGIS_FUSION', 'ingesting backend voice report corr=$corr');
    try {
      await fusionRepository.ingestEvent(
        SecurityEvent(
          eventId: 'backend-aasist-${nowUtc.microsecondsSinceEpoch}',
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
      await fusionRepository.ingestEvent(
        SecurityEvent(
          eventId: 'backend-ecapa-${nowUtc.microsecondsSinceEpoch + 1}',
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
      await fusionRepository.ingestEvent(
        SecurityEvent(
          eventId: 'backend-whisper-${nowUtc.microsecondsSinceEpoch + 2}',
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
    return res;
  }

  Future<void> completeOnboarding({
    required bool voiceConsent,
    required bool cloudConsent,
  }) async {
    voiceConsentGranted = voiceConsent;
    cloudAnalysisConsent = cloudConsent;
    onboardingCompleted = true;
    await refreshDiagnostics();
  }

  Future<void> refreshDiagnostics() async {
    try {
      platformCapabilities = await platformBridge.getPlatformCapabilities();
      await platformBridge.setScreenProtection(
        enabled: screenProtectionEnabled,
      );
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

  /// Runs on-device model availability check (never fabricates fake scores; AX-706 / AX-708).
  Future<VoiceAnalysisReport> runVoiceCheck({
    required List<double> mono16kSamples,
    bool financialAction = false,
  }) async {
    _log(
      'AEGIS_WHISPER',
      'runVoiceCheck offline check: Whisper Tiny ASR requires backend/cloud (no local whisper ONNX model asset packaged); liveness marked UNAVAILABLE and step-up enforced.',
    );
    try {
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
        qualityStatus: mono16kSamples.length < 16000
            ? QualityStatus.tooShort
            : QualityStatus.ok,
        stepUpRequired: stepUpRequired,
        modelVersions: <String, String>{
          'ecapa_tdnn': ecapa.modelVersion,
          'aasist': aasist.modelVersion,
          'asr': 'unavailable_offline',
        },
        explanation: reasonCode,
        reasonCode: reasonCode,
      );

      final DateTime nowUtc = DateTime.now().toUtc();
      final String corr = 'local-voice-${nowUtc.millisecondsSinceEpoch}';
      _log(
        'AEGIS_FUSION',
        'runVoiceCheck ingest start corr=$corr ecapaAvail=${ecapa.available} aasistAvail=${aasist.available}',
      );

      await fusionRepository.ingestEvent(
        SecurityEvent(
          eventId: 'local-aasist-${nowUtc.microsecondsSinceEpoch}',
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
      await fusionRepository.ingestEvent(
        SecurityEvent(
          eventId: 'local-liveness-${nowUtc.microsecondsSinceEpoch + 2}',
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
      await fusionRepository.ingestEvent(
        SecurityEvent(
          eventId: 'local-ecapa-${nowUtc.microsecondsSinceEpoch + 1}',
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

      timelineEvents = await fusionRepository.listRecentEvents();
      latestDecision = await fusionRepository.evaluateWindow(
        correlationId: corr,
      );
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

  /// Offline-safe URL inspection reusing PureDartUrlClassifier + AegisUrlNormalizer + LocalDomainIntelligence + LocalRiskFusionRepository.
  Future<UrlInspectionReport> inspectUrlLocally(
    String rawUrl, {
    UrlDetectionSource source = UrlDetectionSource.manualInput,
    bool checkRedirects = false,
    bool domainOnly = false,
  }) async {
    _log(
      'AEGIS_URL',
      'inspectUrlLocally start source=${source.wireValue} domainOnly=$domainOnly cloudConsent=$cloudAnalysisConsent',
    );
    try {
      final DateTime nowUtc = DateTime.now().toUtc();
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
        report = UrlInspectionReport(
          canonicalUrl: '',
          originalUrl: candidate,
          finalUrl: '',
          status: EventStatus.blocked,
          riskTier: norm.isBlockedSsrf ? UrlRiskTier.highRisk : UrlRiskTier.error,
          riskScore: 1.0,
          confidence: 1.0,
          indicators: <String>{...norm.indicators, 'UNSAFE_OR_MALFORMED_URL'}.toList(),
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
        report = UrlInspectionReport(
          canonicalUrl: norm.redactedDisplayUrl,
          originalUrl: candidate,
          finalUrl: norm.redactedDisplayUrl,
          status: EventStatus.blocked,
          riskTier: UrlRiskTier.highRisk,
          riskScore: 1.0,
          confidence: 1.0,
          indicators: <String>{
            ...norm.indicators,
            'SSRF_PRIVATE_OR_METADATA_TARGET',
          }.toList(),
          redirectChain: <String>[norm.redactedDisplayUrl],
          explanation: 'URL_SSRF_PRIVATE_TARGET',
          reasonCode: 'URL_SSRF_PRIVATE_TARGET',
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

        UrlInspectionReport? cloudReport;
        if (cloudAnalysisConsent && backendApiClient != null && !domainOnly) {
          final String? token = await _ensureBackendToken();
          if (token != null) {
            cloudReport = await backendApiClient!.inspectUrl(
              bearerToken: token,
              rawUrl: norm.redactedDisplayUrl,
              correlationId: 'mobile-url-${nowUtc.millisecondsSinceEpoch}',
            );
          } else {
            _log(
              'AEGIS_URL',
              'Cloud URL backend unreachable; falling back to local classifier.',
              isError: true,
            );
          }
        }

        if (cloudReport != null) {
          final UrlRiskTier mappedTier = _mapStatusToTier(cloudReport.status);
          report = UrlInspectionReport(
            canonicalUrl: cloudReport.canonicalUrl.isNotEmpty
                ? cloudReport.canonicalUrl
                : norm.redactedDisplayUrl,
            originalUrl: candidate,
            finalUrl: cloudReport.redirectChain.isNotEmpty
                ? cloudReport.redirectChain.last
                : norm.redactedDisplayUrl,
            status: cloudReport.status,
            riskTier: mappedTier,
            riskScore: cloudReport.riskScore,
            confidence: cloudReport.riskScore != null
                ? math.max(cloudReport.riskScore!, 1.0 - cloudReport.riskScore!)
                : null,
            indicators: <String>{...extraIndicators, ...cloudReport.indicators}.toList(),
            redirectChain: cloudReport.redirectChain.isNotEmpty
                ? cloudReport.redirectChain
                : redirectChain,
            explanation: cloudReport.explanation,
            reasonCode: cloudReport.reasonCode,
            reasonParams: cloudReport.reasonParams,
            analysisScope: scope,
            detectionSource: source,
            redirectAnalysisComplete: cloudReport.redirectChain.length > 1 || redirectComplete,
            recommendedAction: mappedTier == UrlRiskTier.safe
                ? RecommendedAction.none
                : RecommendedAction.blockLinkUntilConfirmed,
            timestampUtc: nowUtc,
            isShortenedUrl: norm.isShortenedUrl,
          );
          urlModelVersion = 'backend-url-inspector';
        } else {
          final DomainIntelMatch intelMatch = _domainIntel.lookup(targetHost);
          final String redactedFinal = AegisUrlNormalizer.redactSensitiveUri(targetUri);
          final UrlClassifierPrediction pred = _urlClassifier.predict(
            targetUri,
            redactedFinal,
          );
          urlModelVersion = pred.modelVersion;
          final bool isExec = execMimeDetected ||
              pred.indicators.contains('EXECUTABLE_PAYLOAD_LINK');
          final bool hasStructuralThreat =
              norm.mixedScriptHomograph || norm.isObfuscatedIp;

          final List<String> allIndicators = <String>{
            ...extraIndicators,
            ...pred.indicators,
            if (intelMatch.isMalicious) 'THREAT_INTEL_DOMAIN_MATCH',
          }.toList();

          final EventStatus status;
          final UrlRiskTier riskTier;
          final double score;
          final double? confidence;
          final String rCode;
          final RecommendedAction recAction;

          if (intelMatch.isMalicious) {
            status = EventStatus.malicious;
            riskTier = UrlRiskTier.highRisk;
            score = math.max(pred.probability, 0.92);
            confidence = intelMatch.confidence;
            rCode = 'URL_DOMAIN_INTEL_MATCH';
            recAction = RecommendedAction.blockLinkUntilConfirmed;
          } else if (isExec || hasStructuralThreat || pred.probability >= 0.85) {
            status = EventStatus.malicious;
            riskTier = UrlRiskTier.highRisk;
            score = (isExec || hasStructuralThreat)
                ? math.max(0.90, pred.probability)
                : pred.probability;
            confidence = score;
            rCode = 'URL_ML_FLAGGED';
            recAction = RecommendedAction.blockLinkUntilConfirmed;
          } else if (pred.exceedsThreshold ||
              (norm.isShortenedUrl && !redirectComplete)) {
            status = EventStatus.suspicious;
            riskTier = UrlRiskTier.suspicious;
            score = pred.exceedsThreshold
                ? pred.probability
                : math.max(pred.probability, 0.55);
            confidence = pred.exceedsThreshold ? pred.probability : null;
            rCode = norm.isShortenedUrl && !pred.exceedsThreshold
                ? 'URL_SHORTENER_UNEXPANDED'
                : 'URL_ML_FLAGGED';
            recAction = RecommendedAction.warnUser;
          } else if (intelMatch.isAllowlistedClean) {
            status = EventStatus.benign;
            riskTier = UrlRiskTier.safe;
            score = pred.probability;
            confidence = intelMatch.confidence;
            rCode = 'URL_ALLOWLIST_VERIFIED';
            recAction = RecommendedAction.none;
          } else {
            status = EventStatus.unknown;
            riskTier = UrlRiskTier.unknown;
            score = pred.probability;
            confidence = null;
            rCode = 'URL_ML_UNVERIFIED';
            recAction = RecommendedAction.warnUser;
          }

          _log(
            'AEGIS_URL',
            'Layer 2 classifier model=${pred.modelVersion} prob=${pred.probability} thr=${pred.threshold} status=${status.wireValue} tier=${riskTier.wireValue} scope=${scope.wireValue}',
          );

          report = UrlInspectionReport(
            canonicalUrl: norm.redactedDisplayUrl,
            originalUrl: candidate,
            finalUrl: redactedFinal,
            status: status,
            riskTier: riskTier,
            riskScore: score,
            confidence: confidence,
            indicators: allIndicators,
            redirectChain: redirectChain,
            explanation: rCode,
            reasonCode: rCode,
            reasonParams: <String, Object?>{
              'model': pred.modelVersion,
              'score': score,
              'threshold': pred.threshold,
              'scope': scope.wireValue,
              if (intelMatch.matchedDomain != null)
                'matchedDomain': intelMatch.matchedDomain,
            },
            analysisScope: scope,
            detectionSource: source,
            redirectAnalysisComplete: redirectComplete,
            recommendedAction: recAction,
            timestampUtc: nowUtc,
            isShortenedUrl: norm.isShortenedUrl,
          );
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

  static UrlRiskTier _mapStatusToTier(EventStatus status) {
    switch (status) {
      case EventStatus.benign:
        return UrlRiskTier.safe;
      case EventStatus.suspicious:
        return UrlRiskTier.suspicious;
      case EventStatus.malicious:
      case EventStatus.blocked:
        return UrlRiskTier.highRisk;
      case EventStatus.unknown:
      case EventStatus.uncertain:
        return UrlRiskTier.unknown;
      default:
        return UrlRiskTier.error;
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
        source: report.detectionSource,
        analysisScope: report.analysisScope,
        blocked: isBlockedOrHigh,
        userAction: report.userAction,
        reasonCode: report.reasonCode,
        indicators: report.indicators,
      ),
    );

    await fusionRepository.ingestEvent(
      SecurityEvent(
        eventId: 'local-url-${nowUtc.microsecondsSinceEpoch}',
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
        evidenceReference: displayTarget,
        privacyClassification: PrivacyClassification.pseudonymizedRisk,
        correlationId: 'local-url-${nowUtc.millisecondsSinceEpoch}',
        attributes: <String, Object?>{
          'analysis_scope': report.analysisScope.wireValue,
          'detection_source': report.detectionSource.wireValue,
          'risk_tier': report.riskTier.wireValue,
          'redirect_complete': report.redirectAnalysisComplete,
        },
      ),
    );
    timelineEvents = await fusionRepository.listRecentEvents();
    latestDecision = await fusionRepository.evaluateWindow();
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

    final DateTime nowUtc = DateTime.now().toUtc();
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
      enrolledProfile = null;
      lastVoiceReport = null;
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
