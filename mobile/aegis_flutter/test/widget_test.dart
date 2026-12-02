import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:aegis_flutter/application/aegis_app_state.dart';
import 'package:aegis_flutter/core/l10n/app_localizations.dart';
import 'package:aegis_flutter/core/platform/aegis_platform_bridge.dart';
import 'package:aegis_flutter/data/repositories/backend_api_client.dart';
import 'package:aegis_flutter/data/repositories/local_risk_fusion_repository.dart';
import 'package:aegis_flutter/domain/models/fusion_decision.dart';
import 'package:aegis_flutter/domain/models/security_event.dart';
import 'package:aegis_flutter/main.dart';

class _FakeHealthyBackendClient extends BackendApiClient {
  @override
  Future<BackendHealthStatus?> fetchHealth() async => const BackendHealthStatus(
        status: 'ok',
        schemaVersion: '1.0.0',
        models: <String, String>{
          'ecapa_tdnn': 'AVAILABLE',
          'aasist': 'AVAILABLE',
          'asr': 'AVAILABLE',
        },
      );
}

void main() {
  testWidgets(
      'AEGIS-X onboarding, dashboard, URL SSRF block, and Arabic RTL flow',
      (WidgetTester tester) async {
    final AegisAppState state = AegisAppState(
      fusionRepository: LocalRiskFusionRepository(),
      platformBridge: const UnavailableNativePlatformBridge(platformLabel: 'test'),
    );

    await tester.pumpWidget(AegisXApp(state: state));
    await tester.pumpAndSettle();

    // 1. Onboarding screen is shown first
    expect(find.text(state.strings.onboardingTitle), findsOneWidget);
    await tester.tap(find.text(state.strings.continueAction));
    await tester.pumpAndSettle();

    // 2. Dashboard shows honest MODEL_UNAVAILABLE notice
    expect(find.text(state.strings.modelUnavailableNotice), findsOneWidget);

    // 3. Navigate to URL Scanner and verify SSRF metadata URL is blocked
    await tester.tap(find.text(state.strings.navUrl));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byType(TextField),
      'http://169.254.169.254/latest/meta-data/',
    );
    await tester.tap(find.text(state.strings.inspectUrlAction));
    await tester.pumpAndSettle();
    expect(find.text('Status: BLOCKED'), findsOneWidget);

    // 4. Navigate to Privacy & Settings and toggle Arabic RTL
    await tester.tap(find.text(state.strings.navPrivacy));
    await tester.pumpAndSettle();
    await tester.tap(find.text('العربية (RTL)'));
    await tester.pumpAndSettle();
    expect(state.locale, AegisLocale.ar);
    expect(find.text(state.strings.privacySettingsTitle), findsOneWidget);
  });

  testWidgets('Dashboard shows AVAILABLE when live backend models are loaded',
      (WidgetTester tester) async {
    final AegisAppState state = AegisAppState(
      fusionRepository: LocalRiskFusionRepository(),
      platformBridge: const UnavailableNativePlatformBridge(platformLabel: 'test'),
      backendApiClient: _FakeHealthyBackendClient(),
    );

    await tester.pumpWidget(AegisXApp(state: state));
    await tester.pumpAndSettle();
    await tester.tap(find.text(state.strings.continueAction));
    await tester.pumpAndSettle();

    expect(find.text('Backend (1.0.0): ok'), findsOneWidget);
    expect(find.text('ecapa_tdnn: AVAILABLE'), findsOneWidget);
    expect(find.text('aasist: AVAILABLE'), findsOneWidget);
    expect(find.text('asr: AVAILABLE'), findsOneWidget);
    expect(find.text(state.strings.modelUnavailableNotice), findsNothing);
  });

  testWidgets(
      'Audio capture -> on-device ONNX inference -> fusion -> Flutter UI flow',
      (WidgetTester tester) async {
    final _FakeOnDeviceVoiceBridge fakeBridge = _FakeOnDeviceVoiceBridge();
    final AegisAppState state = AegisAppState(
      fusionRepository: LocalRiskFusionRepository(),
      platformBridge: fakeBridge,
    );

    await tester.pumpWidget(AegisXApp(state: state));
    await tester.pumpAndSettle();

    // Grant explicit microphone consent on onboarding before continuing
    await tester.tap(find.text(state.strings.consentMicrophoneLabel));
    await tester.pumpAndSettle();
    await tester.tap(find.text(state.strings.continueAction));
    await tester.pumpAndSettle();

    // Navigate to Voice screen & grant runtime mic permission via UI button
    await tester.tap(find.text(state.strings.navVoice));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Grant Foreground Microphone Permission'));
    await tester.pumpAndSettle();

    // Start foreground recording and enroll locally via on-device ONNX button
    await tester.tap(find.byIcon(Icons.fiber_manual_record));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Stop & Enroll'));
    await tester.pumpAndSettle();
    expect(state.enrolledProfile, isNotNull);
    expect(fakeBridge.enrollCalled, isTrue);

    // Capture again and verify on-device through ONNX -> Fusion -> UI button
    await tester.tap(find.byIcon(Icons.fiber_manual_record));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('Verify On-Device (ONNX)'));
    await tester.tap(find.text('Verify On-Device (ONNX)'));
    await tester.pumpAndSettle();

    expect(fakeBridge.aasistCalled, isTrue);
    expect(state.lastVoiceReport, isNotNull);
    expect(state.lastVoiceReport!.spoofStatus, EventStatus.spoofSuspected);
    expect(state.latestDecision, isNotNull);
    expect(find.text('Anti-Spoofing (AASIST): SPOOF_SUSPECTED'), findsOneWidget);

    // Offline missing liveness must NEVER pass cleanly even when speaker=MATCH, spoof=GENUINE, financial=false
    fakeBridge.returnGenuine = true;
    final cleanOffline = await state.runVoiceCheck(
      mono16kSamples: List<double>.filled(16000, 0.05),
      financialAction: false,
    );
    expect(cleanOffline.livenessStatus, EventStatus.unavailable);
    expect(cleanOffline.stepUpRequired, isTrue);
    expect(state.latestDecision?.recommendedAction, RecommendedAction.requireStepUpAuth);
    expect(state.latestDecision?.riskLevel, RiskLevel.insufficientEvidence);
  });
}

class _FakeOnDeviceVoiceBridge extends UnavailableNativePlatformBridge {
  _FakeOnDeviceVoiceBridge() : super(platformLabel: 'android-test');

  bool enrollCalled = false;
  bool aasistCalled = false;
  bool returnGenuine = false;

  @override
  Future<bool> requestMicrophonePermission() async => true;

  @override
  Future<bool> startForegroundMicCapture({int maxDurationSeconds = 8}) async =>
      true;

  @override
  Future<CapturedAudioPayload> stopForegroundMicCapture() async {
    // 44-byte WAV header + 16000 PCM16 samples
    final ByteData buf = ByteData(44 + 16000 * 2);
    for (int i = 0; i < 16000; i++) {
      buf.setInt16(44 + i * 2, (i % 100) * 100, Endian.little);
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
    if (modelId == 'ecapa_tdnn' && enroll) {
      enrollCalled = true;
      return const NativeInferenceResponse(
        available: true,
        status: 'ENROLLED',
        score: 1.0,
        modelVersion: 'speechbrain/spkrec-ecapa-voxceleb-onnx-op18',
        message: 'Enrolled locally.',
      );
    }
    if (modelId == 'ecapa_tdnn') {
      return const NativeInferenceResponse(
        available: true,
        status: 'MATCH',
        score: 0.88,
        modelVersion: 'speechbrain/spkrec-ecapa-voxceleb-onnx-op18',
        message: 'Matched locally.',
      );
    }
    aasistCalled = true;
    if (returnGenuine) {
      return const NativeInferenceResponse(
        available: true,
        status: 'GENUINE',
        score: 0.02,
        modelVersion: 'clovaai/aasist-onnx-op18',
        message: 'Genuine audio.',
      );
    }
    return const NativeInferenceResponse(
      available: true,
      status: 'SPOOF_SUSPECTED',
      score: 0.94,
      modelVersion: 'clovaai/aasist-onnx-op18',
      message: 'Spoof detected on-device.',
    );
  }
}
