import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';

import 'package:aegis_flutter/application/aegis_app_state.dart';
import 'package:aegis_flutter/core/platform/aegis_platform_bridge.dart';
import 'package:aegis_flutter/data/repositories/backend_api_client.dart';
import 'package:aegis_flutter/data/repositories/local_risk_fusion_repository.dart';
import 'package:aegis_flutter/domain/models/fusion_decision.dart';
import 'package:aegis_flutter/domain/models/security_event.dart';
import 'package:aegis_flutter/domain/repositories/aegis_repositories.dart';

class _LogRecordingBridge extends UnavailableNativePlatformBridge {
  _LogRecordingBridge({
    this.aasistAvailable = true,
    this.aasistScore = 0.05,
  }) : super(platformLabel: 'test-android');

  final bool aasistAvailable;
  final double? aasistScore;
  final List<String> logs = <String>[];

  @override
  void logDiagnostic(
    String tag,
    String message, {
    bool isError = false,
    Object? error,
    StackTrace? stackTrace,
  }) {
    logs.add('[$tag] $message${error != null ? ' | error=$error' : ''}');
  }

  @override
  Future<bool> requestMicrophonePermission() async => true;

  @override
  Future<bool> startForegroundMicCapture({int maxDurationSeconds = 8}) async =>
      true;

  @override
  Future<CapturedAudioPayload> stopForegroundMicCapture() async {
    final ByteData buf = ByteData(44 + 16000 * 2);
    for (int i = 0; i < 16000; i++) {
      buf.setInt16(44 + i * 2, (i % 80) * 100, Endian.little);
    }
    return CapturedAudioPayload(
      available: true,
      sampleRateHz: 16000,
      channels: 1,
      sampleCount: 16000,
      wavBase64: base64Encode(buf.buffer.asUint8List()),
    );
  }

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
        score: 0.88,
        modelVersion: 'ecapa-test',
        message: 'Matched',
      );
    }
    if (!aasistAvailable) {
      return const NativeInferenceResponse(
        available: false,
        status: 'MODEL_UNAVAILABLE',
        score: null,
        modelVersion: 'unavailable',
        message: 'AASIST missing in test',
      );
    }
    return NativeInferenceResponse(
      available: true,
      status: (aasistScore ?? 0.0) >= 0.60 ? 'SPOOF_SUSPECTED' : 'GENUINE',
      score: aasistScore,
      modelVersion: 'aasist-test',
      message: 'Scored',
    );
  }
}

class _UnreachableBackendClient extends BackendApiClient {
  _UnreachableBackendClient({super.onLog});

  @override
  Future<String?> issueDevSessionToken({
    required String subjectId,
    required String deviceId,
    Duration? timeout,
  }) async => null;

  @override
  Future<VoiceAnalysisReport?> verifyVoice({
    required String bearerToken,
    required bool consentGranted,
    required String audioBase64,
    required String enrolledTemplateId,
    String? challengeId,
    String? correlationId,
    bool financialAction = false,
  }) async => null;
}

class _SuccessfulBackendClient extends BackendApiClient {
  _SuccessfulBackendClient({super.onLog});

  @override
  Future<String?> issueDevSessionToken({
    required String subjectId,
    required String deviceId,
    Duration? timeout,
  }) async => 'dev-test-token';

  @override
  Future<VoiceAnalysisReport?> verifyVoice({
    required String bearerToken,
    required bool consentGranted,
    required String audioBase64,
    required String enrolledTemplateId,
    String? challengeId,
    String? correlationId,
    bool financialAction = false,
  }) async {
    return const VoiceAnalysisReport(
      speakerStatus: EventStatus.match,
      speakerSimilarity: 0.91,
      spoofStatus: EventStatus.genuine,
      spoofScore: 0.04,
      livenessStatus: EventStatus.passed,
      qualityStatus: QualityStatus.ok,
      stepUpRequired: false,
      modelVersions: <String, String>{
        'ecapa_tdnn': 'ecapa-srv',
        'aasist': 'aasist-srv',
        'asr': 'whisper-tiny-srv',
      },
      explanation: 'All backend checks passed.',
    );
  }
}

void main() {
  test('Fusion runs and logs [AEGIS_FUSION] even when AASIST returns null/UNAVAILABLE', () async {
    final _LogRecordingBridge bridge = _LogRecordingBridge(
      aasistAvailable: false,
      aasistScore: null,
    );
    final AegisAppState state = AegisAppState(
      fusionRepository: LocalRiskFusionRepository(onLog: bridge.logDiagnostic),
      platformBridge: bridge,
    );

    final VoiceAnalysisReport rep = await state.runVoiceCheck(
      mono16kSamples: List<double>.filled(16000, 0.05),
      financialAction: false,
    );

    expect(rep.spoofStatus, EventStatus.modelUnavailable);
    expect(rep.spoofScore, isNull);
    expect(rep.speakerStatus, EventStatus.match);
    expect(state.timelineEvents.length, 3);
    expect(state.latestDecision, isNotNull);
    expect(state.latestDecision!.recommendedAction, RecommendedAction.requireStepUpAuth);
    expect(bridge.logs.any((String l) => l.startsWith('[AEGIS_FUSION] evaluateWindow success')), isTrue);
  });

  test('Backend unreachable falls back to on-device check and runs [AEGIS_FUSION]', () async {
    final _LogRecordingBridge bridge = _LogRecordingBridge(
      aasistAvailable: true,
      aasistScore: 0.91,
    );
    final AegisAppState state = AegisAppState(
      fusionRepository: LocalRiskFusionRepository(onLog: bridge.logDiagnostic),
      platformBridge: bridge,
      backendApiClient: _UnreachableBackendClient(onLog: bridge.logDiagnostic),
    );
    state.voiceConsentGranted = true;
    state.microphonePermissionGranted = true;
    state.enrolledProfile = VoiceProfileSummary(
      profileId: 'backend-tpl-1',
      enrolledAtUtc: DateTime.now().toUtc(),
      sampleCount: 1,
      modelVersion: 'speechbrain-srv',
      encryptedAtRest: true,
    );

    await state.startVisibleRecording();
    final VoiceAnalysisReport? rep = await state.stopRecordingAndVerify(financialAction: true);

    expect(rep, isNotNull);
    expect(rep!.livenessStatus, EventStatus.unavailable);
    expect(state.latestDecision, isNotNull);
    expect(state.latestDecision!.riskLevel, RiskLevel.critical);
    expect(bridge.logs.any((String l) => l.startsWith('[AEGIS_WHISPER]')), isTrue);
    expect(bridge.logs.any((String l) => l.startsWith('[AEGIS_FUSION] runVoiceCheck fusion success')), isTrue);
  });

  test('Backend verification success ingests events into LocalRiskFusionRepository and logs [AEGIS_FUSION]', () async {
    final _LogRecordingBridge bridge = _LogRecordingBridge();
    final AegisAppState state = AegisAppState(
      fusionRepository: LocalRiskFusionRepository(onLog: bridge.logDiagnostic),
      platformBridge: bridge,
      backendApiClient: _SuccessfulBackendClient(onLog: bridge.logDiagnostic),
    );
    state.voiceConsentGranted = true;
    state.microphonePermissionGranted = true;
    state.enrolledProfile = VoiceProfileSummary(
      profileId: 'backend-tpl-2',
      enrolledAtUtc: DateTime.now().toUtc(),
      sampleCount: 1,
      modelVersion: 'speechbrain-srv',
      encryptedAtRest: true,
    );

    await state.startVisibleRecording();
    final VoiceAnalysisReport? rep = await state.stopRecordingAndVerify(financialAction: false);

    expect(rep, isNotNull);
    expect(rep!.livenessStatus, EventStatus.passed);
    expect(state.timelineEvents.length, 3);
    expect(state.latestDecision, isNotNull);
    expect(state.latestDecision!.riskLevel, RiskLevel.low);
    expect(bridge.logs.any((String l) => l.startsWith('[AEGIS_FUSION] backend voice fusion done')), isTrue);
  });

  test('URL scan updates LocalRiskFusionRepository and emits [AEGIS_URL] + [AEGIS_FUSION] logs', () async {
    final _LogRecordingBridge bridge = _LogRecordingBridge();
    final AegisAppState state = AegisAppState(
      fusionRepository: LocalRiskFusionRepository(onLog: bridge.logDiagnostic),
      platformBridge: bridge,
    );

    final UrlInspectionReport rep = await state.inspectUrlLocally(
      'https://xn--pple-43d.com/update/client.apk',
    );

    expect(rep.status, EventStatus.malicious);
    expect(state.timelineEvents.length, 1);
    expect(state.latestDecision, isNotNull);
    expect(state.latestDecision!.riskLevel, RiskLevel.critical);
    expect(bridge.logs.any((String l) => l.startsWith('[AEGIS_URL] inspectUrlLocally complete')), isTrue);
    expect(bridge.logs.any((String l) => l.startsWith('[AEGIS_FUSION] inspectUrlLocally fusion updated')), isTrue);
  });
}
