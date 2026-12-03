import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';

import 'package:aegis_flutter/application/aegis_app_state.dart';
import 'package:aegis_flutter/core/events/aegis_alert_manager.dart';
import 'package:aegis_flutter/core/events/aegis_clock.dart';
import 'package:aegis_flutter/core/events/aegis_event_bus.dart';
import 'package:aegis_flutter/core/platform/aegis_platform_bridge.dart';
import 'package:aegis_flutter/data/arabic_scam_analyzer.dart';
import 'package:aegis_flutter/data/repositories/local_risk_fusion_repository.dart';
import 'package:aegis_flutter/domain/models/fusion_decision.dart';
import 'package:aegis_flutter/domain/models/security_event.dart';
import 'package:aegis_flutter/domain/repositories/aegis_repositories.dart';

Uint8List _wavPcm16({
  int sampleRate = 16000,
  int channels = 1,
  double durationSec = 1.6,
  double freqHz = 210.0,
  double amp = 0.30,
}) {
  final int frames = (sampleRate * durationSec).round();
  final int dataSize = frames * channels * 2;
  final ByteData bd = ByteData(44 + dataSize);
  bd.setUint8(0, 0x52);
  bd.setUint8(1, 0x49);
  bd.setUint8(2, 0x46);
  bd.setUint8(3, 0x46);
  bd.setUint32(4, 36 + dataSize, Endian.little);
  bd.setUint8(8, 0x57);
  bd.setUint8(9, 0x41);
  bd.setUint8(10, 0x56);
  bd.setUint8(11, 0x45);
  bd.setUint8(12, 0x66);
  bd.setUint8(13, 0x6D);
  bd.setUint8(14, 0x74);
  bd.setUint8(15, 0x20);
  bd.setUint32(16, 16, Endian.little);
  bd.setUint16(20, 1, Endian.little);
  bd.setUint16(22, channels, Endian.little);
  bd.setUint32(24, sampleRate, Endian.little);
  bd.setUint32(28, sampleRate * channels * 2, Endian.little);
  bd.setUint16(32, channels * 2, Endian.little);
  bd.setUint16(34, 16, Endian.little);
  bd.setUint8(36, 0x64);
  bd.setUint8(37, 0x61);
  bd.setUint8(38, 0x74);
  bd.setUint8(39, 0x61);
  bd.setUint32(40, dataSize, Endian.little);

  int idx = 44;
  for (int i = 0; i < frames; i++) {
    final double val = amp * math.sin(2.0 * math.pi * freqHz * i / sampleRate);
    final int s16 = (val.clamp(-1.0, 1.0) * 32767.0).round();
    for (int c = 0; c < channels; c++) {
      bd.setInt16(idx, s16, Endian.little);
      idx += 2;
    }
  }
  return bd.buffer.asUint8List();
}

class _Phase32StatefulBridge extends UnavailableNativePlatformBridge {
  _Phase32StatefulBridge() : super(platformLabel: 'p32_test');

  final Map<String, String> testKeyStore = <String, String>{};
  bool grantMicPermission = true;
  bool allowMicStart = true;
  bool throwOnStopCapture = false;
  bool failEcapa = false;
  bool failAasist = false;
  bool micActive = false;

  @override
  Future<bool> requestMicrophonePermission() async => grantMicPermission;

  @override
  Future<bool> startForegroundMicCapture({int maxDurationSeconds = 8}) async {
    if (!allowMicStart) return false;
    micActive = true;
    return true;
  }

  @override
  Future<CapturedAudioPayload> stopForegroundMicCapture() async {
    micActive = false;
    if (throwOnStopCapture) {
      throw StateError('Simulated interrupted AudioRecord hardware buffer');
    }
    return CapturedAudioPayload(
      available: true,
      sampleRateHz: 16000,
      channels: 1,
      sampleCount: 25600,
      wavBase64: base64Encode(_wavPcm16(freqHz: 210.0)),
    );
  }

  @override
  Future<void> storeSecretKey({
    required String keyId,
    required String base64Key,
  }) async {
    testKeyStore[keyId] = base64Key;
  }

  @override
  Future<String?> readSecretKey({required String keyId}) async =>
      testKeyStore[keyId];

  @override
  Future<void> deleteSecretKey({required String keyId}) async {
    testKeyStore.remove(keyId);
  }

  @override
  Future<NativeInferenceResponse> runOnDeviceInference({
    required String modelId,
    required List<double> mono16kSamples,
    bool enroll = false,
  }) async {
    if (modelId == 'ecapa_tdnn') {
      if (failEcapa) {
        return const NativeInferenceResponse(
          available: false,
          status: 'MODEL_UNAVAILABLE',
          modelVersion: 'unavailable',
          message: 'Simulated ECAPA model load failure.',
        );
      }
      if (enroll) {
        testKeyStore['local_ecapa_template'] = 'SYNTHETIC_WRAPPED_TEST_TEMPLATE';
        return const NativeInferenceResponse(
          available: true,
          status: 'ENROLLED',
          score: 1.0,
          modelVersion: 'speechbrain/spkrec-ecapa-voxceleb-onnx-op18',
          message: 'Synthetic enrollment stored in test keystore.',
        );
      }
      final bool hasTemplate = testKeyStore.containsKey('local_ecapa_template');
      return NativeInferenceResponse(
        available: true,
        status: hasTemplate ? 'MATCH' : 'UNCERTAIN',
        score: hasTemplate ? 0.91 : null,
        modelVersion: 'speechbrain/spkrec-ecapa-voxceleb-onnx-op18',
        message: hasTemplate ? 'Synthetic match' : 'No local template stored.',
      );
    }
    if (modelId == 'aasist') {
      if (failAasist) {
        return const NativeInferenceResponse(
          available: false,
          status: 'MODEL_UNAVAILABLE',
          modelVersion: 'unavailable',
          message: 'Simulated AASIST failure.',
        );
      }
      return const NativeInferenceResponse(
        available: true,
        status: 'GENUINE',
        score: 0.05,
        modelVersion: 'clovaai/aasist-onnx-op18',
        message: 'Synthetic genuine score.',
      );
    }
    return const NativeInferenceResponse(
      available: false,
      status: 'MODEL_UNAVAILABLE',
      modelVersion: 'unavailable',
      message: 'Model unsupported in test bridge.',
    );
  }
}

AegisAppState _makeAppState({
  required _Phase32StatefulBridge bridge,
  required AegisClock clock,
  AegisEventBus? bus,
}) {
  final AegisEventBus sharedBus = bus ?? AegisEventBus(clock: clock);
  return AegisAppState(
    fusionRepository: LocalRiskFusionRepository(clock: clock),
    platformBridge: bridge,
    clock: clock,
    eventBus: sharedBus,
    alertManager: AegisAlertManager(clock: clock),
  );
}

void main() {
  group('Phase 3.2 Automated Audio Security Validation (Flutter)', () {
    test('Persisted local enrollment restores on restart and clears cleanly on delete', () async {
      final _Phase32StatefulBridge bridge = _Phase32StatefulBridge();
      final ManualAegisClock clock = ManualAegisClock(
        DateTime.utc(2026, 12, 3, 21, 30, 0),
      );
      final AegisAppState s1 = _makeAppState(bridge: bridge, clock: clock);
      s1.voiceConsentGranted = true;
      s1.microphonePermissionGranted = true;

      expect(s1.enrolledProfile, isNull);
      expect(await s1.startVisibleRecording(), isTrue);
      final VoiceProfileSummary? enrolled = await s1.stopRecordingAndEnroll();
      expect(enrolled, isNotNull);
      expect(bridge.testKeyStore.containsKey('local_ecapa_template'), isTrue);

      // Restart simulation: new AegisAppState reading persisted local key
      final AegisAppState s2 = _makeAppState(bridge: bridge, clock: clock);
      await s2.loadSavedPreferences();
      expect(s2.enrolledProfile, isNotNull);
      expect(s2.enrolledProfile!.profileId, 'local-onnx-template');

      // Delete wipes local_ecapa_template -> fresh restart stays empty
      await s2.deleteAllLocalData();
      expect(s2.enrolledProfile, isNull);
      expect(bridge.testKeyStore.containsKey('local_ecapa_template'), isFalse);

      final AegisAppState s3 = _makeAppState(bridge: bridge, clock: clock);
      await s3.loadSavedPreferences();
      expect(s3.enrolledProfile, isNull);
    });

    test('Permission denial, mic unavailable, and interrupted capture recover cleanly', () async {
      final _Phase32StatefulBridge bridge = _Phase32StatefulBridge();
      final ManualAegisClock clock = ManualAegisClock(
        DateTime.utc(2026, 12, 3, 21, 31, 0),
      );
      final AegisAppState state = _makeAppState(bridge: bridge, clock: clock);
      state.voiceConsentGranted = true;

      // Permission denied
      bridge.grantMicPermission = false;
      expect(await state.startVisibleRecording(), isFalse);
      expect(state.lastVoiceStatusCode, 'MIC_DENIED');
      expect(state.isRecordingSession, isFalse);

      // Permission granted but AudioRecord init unavailable
      bridge.grantMicPermission = true;
      bridge.allowMicStart = false;
      expect(await state.startVisibleRecording(), isFalse);
      expect(state.lastVoiceStatusCode, 'MIC_UNAVAILABLE');

      // Interrupted capture during stop resets recording state cleanly
      bridge.allowMicStart = true;
      expect(await state.startVisibleRecording(), isTrue);
      bridge.throwOnStopCapture = true;
      final VoiceProfileSummary? failed = await state.stopRecordingAndEnroll();
      expect(failed, isNull);
      expect(state.isRecordingSession, isFalse);
    });

    test('Arabic/Egyptian Arabic/English scam matrix, redaction & Whisper UNAVAILABLE isolation', () async {
      const PureDartArabicScamAnalyzer scamAnalyzer = PureDartArabicScamAnalyzer();
      final Map<String, bool> cases = <String, bool>{
        'ابعتلي كود التفعيل OTP 445599 حالا': true,
        'حوللي مبلغ فورا على انستاباي': true,
        'نزل برنامج AnyDesk دلوقتي واديني الكود': true,
        'Please read the verification code and send it now': true,
        'أنا رايح البنك أسحب فلوس النهارده': false,
        'محتاج أفهم يعني إيه OTP وإزاي أحمي حسابي': false,
        'السلام عليكم كل عام وانتم بخير': false,
      };
      for (final MapEntry<String, bool> entry in cases.entries) {
        final ScamLanguageSummary rep = scamAnalyzer.analyze(entry.key);
        final bool flagged = rep.status == EventStatus.suspicious;
        expect(flagged, entry.value, reason: 'Failed case: ${entry.key}');
      }

      // Verify AASIST failure isolated from ECAPA + redaction + Whisper UNAVAILABLE
      final _Phase32StatefulBridge bridge = _Phase32StatefulBridge()..failAasist = true;
      final ManualAegisClock clock = ManualAegisClock(
        DateTime.utc(2026, 12, 3, 21, 32, 0),
      );
      final List<SecurityEvent> captured = <SecurityEvent>[];
      final AegisEventBus bus = AegisEventBus(clock: clock);
      bus.subscribe('p32_tap', (SecurityEvent e) async {
        captured.add(e);
      });
      final AegisAppState state = _makeAppState(bridge: bridge, clock: clock, bus: bus);

      final VoiceAnalysisReport rep = await state.analyzeSelectedWavBytes(
        _wavPcm16(),
        optionalTranscript: 'ابعتلي كود التفعيل 445599 على AnyDesk',
      );
      expect(rep.spoofStatus, EventStatus.modelUnavailable);
      expect(rep.speakerStatus, EventStatus.uncertain); // ECAPA ran cleanly despite AASIST fail
      expect(rep.livenessStatus, EventStatus.unavailable); // Honest Whisper UNAVAILABLE
      expect(rep.scamIndicators?.status, EventStatus.suspicious);
      for (final SecurityEvent ev in captured) {
        expect(ev.evidenceReference.contains('445599'), isFalse);
      }
    });

    test('Audio + URL + Overlay 6-permutation invariance', () async {
      final DateTime t0 = DateTime.utc(2026, 12, 3, 21, 35, 0);
      final List<SecurityEvent> baseEvents = <SecurityEvent>[
        SecurityEvent(
          eventId: 'p32-a1',
          eventType: EventType.audioAntiSpoof,
          sourceModule: 'aasist_onnx_mobile',
          eventTimeUtc: t0,
          ingestTimeUtc: t0,
          confidence: 0.90,
          riskScore: 0.92,
          modelVersion: 'aasist-onnx-v1',
          status: EventStatus.spoofSuspected,
          qualityStatus: QualityStatus.ok,
          evidenceReference: 'aasist-local',
          privacyClassification: PrivacyClassification.publicData,
          correlationId: 'p32-c1',
        ),
        SecurityEvent(
          eventId: 'p32-u1',
          eventType: EventType.urlInspection,
          sourceModule: 'url_logreg_mobile',
          eventTimeUtc: t0,
          ingestTimeUtc: t0,
          confidence: 0.94,
          riskScore: 0.89,
          modelVersion: 'aegis-url-logreg-v1',
          status: EventStatus.malicious,
          qualityStatus: QualityStatus.ok,
          evidenceReference: 'https://phishing.test.aegisx.invalid',
          privacyClassification: PrivacyClassification.publicData,
          correlationId: 'p32-c1',
        ),
        SecurityEvent(
          eventId: 'p32-p1',
          eventType: EventType.platformSecurity,
          sourceModule: 'android_overlay_probe',
          eventTimeUtc: t0,
          ingestTimeUtc: t0,
          confidence: 0.85,
          riskScore: 0.80,
          modelVersion: 'android-overlay-v1',
          status: EventStatus.suspicious,
          qualityStatus: QualityStatus.ok,
          evidenceReference: 'filterTouchesWhenObscured',
          privacyClassification: PrivacyClassification.publicData,
          correlationId: 'p32-c1',
        ),
      ];

      final List<List<int>> perms = <List<int>>[
        <int>[0, 1, 2],
        <int>[0, 2, 1],
        <int>[1, 0, 2],
        <int>[1, 2, 0],
        <int>[2, 0, 1],
        <int>[2, 1, 0],
      ];

      final Set<String> signatures = <String>{};
      for (final List<int> p in perms) {
        final LocalRiskFusionRepository repo = LocalRiskFusionRepository(
          clock: ManualAegisClock(t0),
        );
        for (final int idx in p) {
          await repo.ingestEvent(baseEvents[idx]);
        }
        final FusionDecision dec = await repo.evaluateWindow(correlationId: 'p32-c1');
        signatures.add(
          '${dec.riskLevel.wireValue}|${dec.aggregatedRiskScore?.toStringAsFixed(6)}|${dec.recommendedAction}',
        );
      }
      expect(signatures.length, 1);
      expect(signatures.first.startsWith('CRITICAL|'), isTrue);
    });
  });
}
