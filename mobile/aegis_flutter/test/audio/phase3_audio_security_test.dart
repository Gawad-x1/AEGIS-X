import 'dart:math' as math;
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';

import 'package:aegis_flutter/application/aegis_app_state.dart';
import 'package:aegis_flutter/core/events/aegis_alert_manager.dart';
import 'package:aegis_flutter/core/events/aegis_clock.dart';
import 'package:aegis_flutter/core/events/aegis_event_bus.dart';
import 'package:aegis_flutter/core/platform/aegis_platform_bridge.dart';
import 'package:aegis_flutter/data/arabic_scam_analyzer.dart';
import 'package:aegis_flutter/data/audio_quality_analyzer.dart';
import 'package:aegis_flutter/data/repositories/local_risk_fusion_repository.dart';
import 'package:aegis_flutter/domain/models/fusion_decision.dart';
import 'package:aegis_flutter/domain/models/security_event.dart';
import 'package:aegis_flutter/domain/repositories/aegis_repositories.dart';

Uint8List _buildPcm16Wav({
  int sampleRate = 16000,
  int channels = 1,
  double durationSec = 1.5,
  double amp = 0.25,
}) {
  final int frames = (sampleRate * durationSec).round();
  final int dataSize = frames * channels * 2;
  final ByteData bd = ByteData(44 + dataSize);
  // RIFF
  bd.setUint8(0, 0x52);
  bd.setUint8(1, 0x49);
  bd.setUint8(2, 0x46);
  bd.setUint8(3, 0x46);
  bd.setUint32(4, 36 + dataSize, Endian.little);
  // WAVE
  bd.setUint8(8, 0x57);
  bd.setUint8(9, 0x41);
  bd.setUint8(10, 0x56);
  bd.setUint8(11, 0x45);
  // fmt
  bd.setUint8(12, 0x66);
  bd.setUint8(13, 0x6D);
  bd.setUint8(14, 0x74);
  bd.setUint8(15, 0x20);
  bd.setUint32(16, 16, Endian.little);
  bd.setUint16(20, 1, Endian.little); // PCM
  bd.setUint16(22, channels, Endian.little);
  bd.setUint32(24, sampleRate, Endian.little);
  bd.setUint32(28, sampleRate * channels * 2, Endian.little);
  bd.setUint16(32, channels * 2, Endian.little);
  bd.setUint16(34, 16, Endian.little);
  // data
  bd.setUint8(36, 0x64);
  bd.setUint8(37, 0x61);
  bd.setUint8(38, 0x74);
  bd.setUint8(39, 0x61);
  bd.setUint32(40, dataSize, Endian.little);

  int idx = 44;
  for (int i = 0; i < frames; i++) {
    final double val = amp * math.sin(2.0 * math.pi * 220.0 * i / sampleRate);
    final int s16 = (val.clamp(-1.0, 1.0) * 32767.0).round();
    for (int c = 0; c < channels; c++) {
      bd.setInt16(idx, s16, Endian.little);
      idx += 2;
    }
  }
  return bd.buffer.asUint8List();
}

class _Phase3TestBridge extends UnavailableNativePlatformBridge {
  _Phase3TestBridge({this.failEcapa = false}) : super(platformLabel: 'test');

  final bool failEcapa;

  @override
  Future<bool> requestMicrophonePermission() async => true;

  @override
  Future<bool> startForegroundMicCapture({int maxDurationSeconds = 8}) async =>
      true;

  @override
  Future<CapturedAudioPayload> stopForegroundMicCapture() async {
    return const CapturedAudioPayload(
      available: true,
      sampleRateHz: 16000,
      channels: 1,
      sampleCount: 24000,
      wavBase64: '',
    );
  }

  @override
  Future<NativeInferenceResponse> runOnDeviceInference({
    required String modelId,
    required List<double> mono16kSamples,
    bool enroll = false,
  }) async {
    if (modelId == 'ecapa_tdnn' && enroll) {
      return const NativeInferenceResponse(
        available: true,
        status: 'ENROLLED',
        score: 1.0,
        modelVersion: 'ecapa-p3-onnx',
        message: 'Enrolled locally',
      );
    }
    if (modelId == 'ecapa_tdnn') {
      if (failEcapa) {
        return const NativeInferenceResponse(
          available: false,
          status: 'MODEL_UNAVAILABLE',
          score: null,
          modelVersion: 'unavailable',
          message: 'ECAPA missing',
        );
      }
      return const NativeInferenceResponse(
        available: true,
        status: 'MATCH',
        score: 0.89,
        modelVersion: 'ecapa-p3-onnx',
        message: 'Matched',
      );
    }
    return const NativeInferenceResponse(
      available: true,
      status: 'SPOOF_SUSPECTED',
      score: 0.93,
      modelVersion: 'aasist-p3-onnx',
      message: 'Spoof suspected',
    );
  }
}

void main() {
  group('Phase 3 Audio Quality & WAV Decoding (Isolate)', () {
    test('Detects clean, silent, clipped, short, and stereo 44.1kHz WAV accurately', () async {
      const PureDartAudioQualityAnalyzer q = PureDartAudioQualityAnalyzer();

      final PureDartAudioQualityResult clean = await q.analyzeInIsolate(
        List<double>.generate(
          24000,
          (int i) => 0.25 * math.sin(2.0 * math.pi * 220.0 * i / 16000.0),
        ),
      );
      expect(clean.qualityStatus, QualityStatus.ok);
      expect(clean.silenceRatio, lessThan(0.05));
      expect(clean.clippingRatio, 0.0);

      final PureDartAudioQualityResult silent = q.analyzeSync(
        List<double>.filled(24000, 0.0),
      );
      expect(silent.qualityStatus, QualityStatus.silence);
      expect(silent.silenceRatio, 1.0);

      final PureDartAudioQualityResult clipped = q.analyzeSync(
        List<double>.filled(24000, 1.0),
      );
      expect(clipped.qualityStatus, QualityStatus.clipping);
      expect(clipped.clippingRatio, greaterThan(0.9));

      final PureDartAudioQualityResult short = q.analyzeSync(
        List<double>.filled(8000, 0.25),
      );
      expect(short.qualityStatus, QualityStatus.tooShort);

      // Stereo 44.1 kHz WAV decoding + resampling in background Isolate
      final Uint8List wav44k = _buildPcm16Wav(
        sampleRate: 44100,
        channels: 2,
        durationSec: 1.5,
      );
      final DecodedWavPcm16 decoded =
          await PureDartAudioQualityAnalyzer.parseWavBytesInIsolate(wav44k);
      expect(decoded.originalSampleRateHz, 44100);
      expect(decoded.originalChannelCount, 2);
      expect(decoded.mono16kSamples.length, inInclusiveRange(23500, 24500));

      // Corrupt WAV bytes rejected cleanly
      expect(
        () => PureDartAudioQualityAnalyzer.parseWavBytesSync(
          Uint8List.fromList(<int>[1, 2, 3, 4, 5]),
        ),
        throwsFormatException,
      );
    });
  });

  group('Phase 3 Arabic & Egyptian Arabic Scam Indicators', () {
    test('Flags multi-factor Egyptian Arabic / mixed vishing scripts and avoids false positives', () {
      const PureDartArabicScamAnalyzer scam = PureDartArabicScamAnalyzer();

      // Benign ordinary mentions must NOT trigger fraud warning
      expect(scam.analyze('أنا رايح البنك أسحب فلوس').severity, 'NONE');
      expect(scam.analyze('محتاج أفهم يعني إيه OTP').severity, 'NONE');

      // Egyptian Arabic + AnyDesk + OTP solicitation triggers HIGH_INDICATOR
      final ScamLanguageSummary hit = scam.analyze(
        'معاك خدمة عملاء البنك حسابك هيتقفل ابعتلي كود التفعيل فورا ونزل برنامج AnyDesk',
      );
      expect(hit.severity, 'HIGH_INDICATOR');
      expect(hit.status, EventStatus.suspicious);
      expect(hit.categories, contains('OTP_SOLICITATION'));
      expect(hit.categories, contains('REMOTE_ACCESS_PRESSURE'));
    });
  });

  group('Phase 3 AegisAppState + EventBus + AlertManager Isolation', () {
    test('WAV inspection publishes AUDIO_QUALITY/SPEAKER/SPOOF/SCAM_LANG even if ECAPA fails', () async {
      final ManualAegisClock clock = ManualAegisClock(
        DateTime.utc(2026, 6, 1, 18, 0, 0),
      );
      final AegisEventBus bus = AegisEventBus(clock: clock);
      final List<SecurityEvent> busEvents = <SecurityEvent>[];
      bus.subscribe('phase3_tap', (SecurityEvent e) async {
        busEvents.add(e);
      });

      // Even if ECAPA is unavailable, AASIST & Arabic scam indicators must still protect the user
      final AegisAppState state = AegisAppState(
        fusionRepository: LocalRiskFusionRepository(clock: clock),
        platformBridge: _Phase3TestBridge(failEcapa: true),
        clock: clock,
        eventBus: bus,
        alertManager: AegisAlertManager(clock: clock),
      );

      final Uint8List wav = _buildPcm16Wav(durationSec: 1.5, amp: 0.25);
      final VoiceAnalysisReport rep = await state.analyzeSelectedWavBytes(
        wav,
        financialAction: true,
        optionalTranscript: 'حسابك هيتقفل ابعتلي كود التفعيل فورا وحول انستاباي حالا',
      );
      expect(rep.speakerStatus, EventStatus.modelUnavailable);
      expect(rep.speakerState, 'MODEL_UNAVAILABLE');
      expect(rep.spoofStatus, EventStatus.spoofSuspected);
      expect(rep.impersonationAssessment, 'POTENTIAL_SPOOFING');
      expect(rep.qualityDetails, isNotNull);
      expect(rep.scamIndicators?.severity, 'HIGH_INDICATOR');
      expect(
        busEvents.any((SecurityEvent e) => e.eventType == EventType.audioQuality),
        isTrue,
      );
      expect(
        busEvents.any(
          (SecurityEvent e) =>
              e.eventType == EventType.systemDiagnostic &&
              e.attributes['sub_event'] == 'SCAM_LANGUAGE_INDICATOR',
        ),
        isTrue,
      );
      expect(state.latestDecision!.riskLevel, RiskLevel.critical);
      expect(state.activeAlerts, isNotEmpty);

      // Transcript-only indicator analysis + clean deletion
      clock.advance(const Duration(seconds: 5));
      final ScamLanguageSummary langOnly =
          await state.analyzeVoiceTranscriptIndicators(
        'نزل AnyDesk وابعت الرقم السري حالا',
      );
      expect(langOnly.severity, 'HIGH_INDICATOR');
      expect(state.lastScamLanguageSummary, isNotNull);

      await state.deleteAllLocalData();
      expect(state.lastScamLanguageSummary, isNull);
    });
  });
}
