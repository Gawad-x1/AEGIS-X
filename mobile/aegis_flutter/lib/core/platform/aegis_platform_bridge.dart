import '../../domain/repositories/aegis_repositories.dart';

/// Typed platform channel contract between Dart and Kotlin/Swift bridges (AX-005 / AX-803..AX-809).
///
/// Channel name: `com.aegisx.security/platform`
class AegisPlatformChannelContract {
  const AegisPlatformChannelContract._();

  static const String channelName = 'com.aegisx.security/platform';
  static const String micStreamChannelName = 'com.aegisx.security/mic_stream';
  static const String vpnEventsChannelName = 'com.aegisx.security/vpn_events';
  static const String methodGetCapabilities = 'getPlatformCapabilities';
  static const String methodSetScreenProtection = 'setScreenProtection';
  static const String methodAuthenticateStepUp = 'authenticateStepUp';
  static const String methodStoreSecretKey = 'storeSecretKey';
  static const String methodReadSecretKey = 'readSecretKey';
  static const String methodDeleteSecretKey = 'deleteSecretKey';
  static const String methodRequestMicPermission = 'requestMicrophonePermission';
  static const String methodStartMicCapture = 'startForegroundMicCapture';
  static const String methodStopMicCapture = 'stopForegroundMicCapture';
  static const String methodRunLocalOnnx = 'runOnDeviceInference';
  static const String methodReleaseLocalModels = 'releaseOnDeviceModels';
  static const String methodLogDiagnostic = 'logDiagnostic';
  static const String methodSavePreferences = 'savePreferences';
  static const String methodLoadPreferences = 'loadPreferences';
  static const String methodConsumeQaIntent = 'consumePendingQaIntent';
  static const String methodConsumeIncomingUrl = 'consumePendingIncomingUrl';
  static const String methodOpenUrlExternal = 'openUrlInExternalBrowser';
  static const String methodGetVpnStatus = 'getVpnStatus';
  static const String methodRequestVpnConsent = 'requestVpnConsent';
  static const String methodStartLocalVpn = 'startLocalVpn';
  static const String methodStopLocalVpn = 'stopLocalVpn';
  static const String methodUpdateVpnBlocklist = 'updateVpnBlocklist';
}

class IncomingUrlPayload {
  const IncomingUrlPayload({
    required this.rawUrl,
    required this.source,
    this.referrerPackage,
  });

  final String rawUrl;
  final UrlDetectionSource source;
  final String? referrerPackage;

  static IncomingUrlPayload? fromWire(Map<String, Object?>? map) {
    if (map == null) return null;
    final String raw = (map['url'] ?? '').toString().trim();
    if (raw.isEmpty) return null;
    final String srcWire = (map['source'] ?? 'ANDROID_ACTION_SEND').toString();
    final UrlDetectionSource src = UrlDetectionSource.values.firstWhere(
      (UrlDetectionSource s) => s.wireValue == srcWire,
      orElse: () => UrlDetectionSource.androidActionSend,
    );
    return IncomingUrlPayload(
      rawUrl: raw,
      source: src,
      referrerPackage: map['referrer']?.toString(),
    );
  }
}

class VpnStatusPayload {
  const VpnStatusPayload({
    required this.status,
    required this.consentGranted,
    this.blockedCount = 0,
    this.warningCount = 0,
    this.observedCount = 0,
    this.lastThreatDomain,
    this.otherVpnActive = false,
    this.errorCode,
  });

  final VpnProtectionStatus status;
  final bool consentGranted;
  final int blockedCount;
  final int warningCount;
  final int observedCount;
  final String? lastThreatDomain;
  final bool otherVpnActive;
  final String? errorCode;

  factory VpnStatusPayload.fromWire(Map<Object?, Object?> map) =>
      VpnStatusPayload(
        status: VpnProtectionStatus.fromWire(
          (map['status'] ?? 'DISCONNECTED').toString(),
        ),
        consentGranted: map['consentGranted'] == true,
        blockedCount: (map['blockedCount'] as num?)?.toInt() ?? 0,
        warningCount: (map['warningCount'] as num?)?.toInt() ?? 0,
        observedCount: (map['observedCount'] as num?)?.toInt() ?? 0,
        lastThreatDomain: map['lastThreatDomain']?.toString(),
        otherVpnActive: map['otherVpnActive'] == true,
        errorCode: map['errorCode']?.toString(),
      );
}

class CapturedAudioPayload {
  const CapturedAudioPayload({
    required this.available,
    required this.sampleRateHz,
    required this.channels,
    required this.sampleCount,
    required this.wavBase64,
    this.errorMessage,
  });

  final bool available;
  final int sampleRateHz;
  final int channels;
  final int sampleCount;
  final String? wavBase64;
  final String? errorMessage;
}

class MicStreamSample {
  const MicStreamSample({
    required this.rms,
    required this.peak,
    required this.elapsedMs,
    required this.sampleCount,
  });

  final double rms;
  final double peak;
  final int elapsedMs;
  final int sampleCount;
}

enum StepUpAuthStatus {
  approved('APPROVED'),
  cancelled('CANCELLED'),
  lockedOut('LOCKED_OUT'),
  hardwareUnavailable('HARDWARE_UNAVAILABLE'),
  failed('FAILED');

  const StepUpAuthStatus(this.wireValue);
  final String wireValue;

  static StepUpAuthStatus fromWire(String value) =>
      StepUpAuthStatus.values.firstWhere(
        (StepUpAuthStatus s) => s.wireValue == value,
        orElse: () => StepUpAuthStatus.failed,
      );
}

class NativeStepUpResponse {
  const NativeStepUpResponse({
    required this.status,
    required this.factorType,
    required this.message,
  });

  final StepUpAuthStatus status;
  final String factorType;
  final String message;

  bool get isApproved => status == StepUpAuthStatus.approved;
}

class NativeInferenceResponse {
  const NativeInferenceResponse({
    required this.available,
    required this.status,
    this.score,
    required this.modelVersion,
    required this.message,
  });

  final bool available;
  final String status;
  final double? score;
  final String modelVersion;
  final String message;
}

abstract interface class NativePlatformBridge {
  Future<PlatformCapabilityMatrix> getPlatformCapabilities();
  Future<bool> setScreenProtection({required bool enabled});
  Future<NativeStepUpResponse> authenticateStepUp({
    required String localizedReason,
  });
  Future<void> storeSecretKey({
    required String keyId,
    required String base64Key,
  });
  Future<String?> readSecretKey({required String keyId});
  Future<void> deleteSecretKey({required String keyId});
  Future<bool> requestMicrophonePermission();
  Future<bool> startForegroundMicCapture({int maxDurationSeconds = 8});
  Future<CapturedAudioPayload> stopForegroundMicCapture();
  Stream<MicStreamSample> micTelemetryStream();
  Future<NativeInferenceResponse> runOnDeviceInference({
    required String modelId,
    required List<double> mono16kSamples,
    bool enroll = false,
  });
  Future<void> releaseOnDeviceModels();
  void logDiagnostic(
    String tag,
    String message, {
    bool isError = false,
    Object? error,
    StackTrace? stackTrace,
  });
  Future<void> savePreferences({
    required String localeCode,
    required bool useArabicIndicDigits,
    bool? cloudAnalysisConsent,
    bool? deepUrlInspectionConsent,
  });
  Future<Map<String, Object?>> loadPreferences();
  Future<Map<String, Object?>?> consumePendingQaIntent();
  Future<IncomingUrlPayload?> consumePendingIncomingUrl();
  Future<bool> openUrlInExternalBrowser({required String url});
  Future<VpnStatusPayload> getVpnStatus();
  Future<bool> requestVpnConsent();
  Future<VpnStatusPayload> startLocalVpn();
  Future<VpnStatusPayload> stopLocalVpn();
  Future<bool> updateVpnBlocklist({required List<String> domains});
  Stream<Map<String, Object?>> vpnEventStream();
}

/// Safe default fallback bridge for desktop/unit tests when no native channel exists.
class UnavailableNativePlatformBridge implements NativePlatformBridge {
  const UnavailableNativePlatformBridge({this.platformLabel = 'unsupported'});

  final String platformLabel;

  @override
  Future<PlatformCapabilityMatrix> getPlatformCapabilities() async {
    return PlatformCapabilityMatrix(
      platformName: platformLabel,
      screenProtection: PlatformCapabilityAvailability.unavailable,
      tapjackingProtection: PlatformCapabilityAvailability.unavailable,
      foregroundMicrophoneCapture: PlatformCapabilityAvailability.unavailable,
      osBiometricStepUp: PlatformCapabilityAvailability.unavailable,
      globalMicControl: PlatformCapabilityAvailability.unavailable,
      crossAppOverlayRemoval: PlatformCapabilityAvailability.unavailable,
      smsOtpHarvesting: PlatformCapabilityAvailability.unavailable,
    );
  }

  @override
  Future<bool> setScreenProtection({required bool enabled}) async => false;

  @override
  Future<NativeStepUpResponse> authenticateStepUp({
    required String localizedReason,
  }) async {
    return const NativeStepUpResponse(
      status: StepUpAuthStatus.hardwareUnavailable,
      factorType: 'none',
      message:
          'OS biometric step-up bridge is unavailable in this environment.',
    );
  }

  @override
  Future<void> storeSecretKey({
    required String keyId,
    required String base64Key,
  }) async {}

  @override
  Future<String?> readSecretKey({required String keyId}) async => null;

  @override
  Future<void> deleteSecretKey({required String keyId}) async {}

  @override
  Future<bool> requestMicrophonePermission() async => false;

  @override
  Future<bool> startForegroundMicCapture({int maxDurationSeconds = 8}) async =>
      false;

  @override
  Future<CapturedAudioPayload> stopForegroundMicCapture() async {
    return const CapturedAudioPayload(
      available: false,
      sampleRateHz: 16000,
      channels: 1,
      sampleCount: 0,
      wavBase64: null,
      errorMessage: 'Foreground microphone bridge is unavailable on this platform.',
    );
  }

  @override
  Stream<MicStreamSample> micTelemetryStream() => const Stream<MicStreamSample>.empty();

  @override
  Future<NativeInferenceResponse> runOnDeviceInference({
    required String modelId,
    required List<double> mono16kSamples,
    bool enroll = false,
  }) async {
    return NativeInferenceResponse(
      available: false,
      status: 'MODEL_UNAVAILABLE',
      score: null,
      modelVersion: 'unavailable',
      message:
          'On-device ONNX runtime/checkpoint is not installed for $modelId.',
    );
  }

  @override
  Future<void> releaseOnDeviceModels() async {}

  @override
  void logDiagnostic(
    String tag,
    String message, {
    bool isError = false,
    Object? error,
    StackTrace? stackTrace,
  }) {
    final StringBuffer sb = StringBuffer('[$tag] $message');
    if (error != null) sb.write(' | error=$error');
    if (stackTrace != null) sb.write('\n$stackTrace');
    // ignore: avoid_print
    print(sb.toString());
  }

  @override
  Future<void> savePreferences({
    required String localeCode,
    required bool useArabicIndicDigits,
    bool? cloudAnalysisConsent,
    bool? deepUrlInspectionConsent,
  }) async {}

  @override
  Future<Map<String, Object?>> loadPreferences() async =>
      const <String, Object?>{};

  @override
  Future<Map<String, Object?>?> consumePendingQaIntent() async => null;

  @override
  Future<IncomingUrlPayload?> consumePendingIncomingUrl() async => null;

  @override
  Future<bool> openUrlInExternalBrowser({required String url}) async => false;

  @override
  Future<VpnStatusPayload> getVpnStatus() async => const VpnStatusPayload(
        status: VpnProtectionStatus.disconnected,
        consentGranted: false,
      );

  @override
  Future<bool> requestVpnConsent() async => false;

  @override
  Future<VpnStatusPayload> startLocalVpn() async => const VpnStatusPayload(
        status: VpnProtectionStatus.error,
        consentGranted: false,
        errorCode: 'VPN_PLATFORM_UNAVAILABLE',
      );

  @override
  Future<VpnStatusPayload> stopLocalVpn() async => const VpnStatusPayload(
        status: VpnProtectionStatus.disconnected,
        consentGranted: false,
      );

  @override
  Future<bool> updateVpnBlocklist({required List<String> domains}) async => false;

  @override
  Stream<Map<String, Object?>> vpnEventStream() =>
      const Stream<Map<String, Object?>>.empty();
}
