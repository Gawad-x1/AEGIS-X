import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_localizations/flutter_localizations.dart';

import 'application/aegis_app_state.dart';
import 'core/events/aegis_alert_manager.dart';
import 'core/events/aegis_clock.dart';
import 'core/events/aegis_event_bus.dart';
import 'core/l10n/app_localizations.dart';
import 'core/platform/aegis_platform_bridge.dart';
import 'data/domain_intel.dart';
import 'data/repositories/backend_api_client.dart';
import 'data/repositories/local_risk_fusion_repository.dart';
import 'data/url_classifier.dart';
import 'domain/repositories/aegis_repositories.dart';
import 'features/aegis_screens.dart';

/// Flutter MethodChannel adapter wired to Kotlin (Android) and Swift (iOS) bridges.
class MethodChannelNativeBridge implements NativePlatformBridge {
  MethodChannelNativeBridge()
    : _channel = const MethodChannel(AegisPlatformChannelContract.channelName),
      _micStreamChannel = const EventChannel(
        AegisPlatformChannelContract.micStreamChannelName,
      ),
      _vpnEventsChannel = const EventChannel(
        AegisPlatformChannelContract.vpnEventsChannelName,
      ),
      _fallback = const UnavailableNativePlatformBridge(
        platformLabel: 'desktop_or_web',
      );

  final MethodChannel _channel;
  final EventChannel _micStreamChannel;
  final EventChannel _vpnEventsChannel;
  final UnavailableNativePlatformBridge _fallback;

  Future<T> _guardPlugin<T>(
    Future<T> Function() action,
    Future<T> Function() onMissing,
  ) async {
    try {
      return await action();
    } on MissingPluginException {
      return onMissing();
    }
  }

  @override
  Future<PlatformCapabilityMatrix> getPlatformCapabilities() {
    return _guardPlugin(() async {
      final Map<Object?, Object?>? raw = await _channel
          .invokeMapMethod<Object?, Object?>(
            AegisPlatformChannelContract.methodGetCapabilities,
          );
      if (raw == null) {
        return _fallback.getPlatformCapabilities();
      }
      PlatformCapabilityAvailability parseAvail(String key) {
        final String val = (raw[key] ?? 'unavailable').toString();
        return PlatformCapabilityAvailability.values.firstWhere(
          (PlatformCapabilityAvailability e) => e.name == val,
          orElse: () => PlatformCapabilityAvailability.unavailable,
        );
      }

      return PlatformCapabilityMatrix(
        platformName: (raw['platformName'] ?? 'unknown').toString(),
        screenProtection: parseAvail('screenProtection'),
        tapjackingProtection: parseAvail('tapjackingProtection'),
        foregroundMicrophoneCapture: parseAvail('foregroundMicrophoneCapture'),
        osBiometricStepUp: parseAvail('osBiometricStepUp'),
        globalMicControl: parseAvail('globalMicControl'),
        crossAppOverlayRemoval: parseAvail('crossAppOverlayRemoval'),
        smsOtpHarvesting: parseAvail('smsOtpHarvesting'),
      );
    }, _fallback.getPlatformCapabilities);
  }

  @override
  Future<bool> setScreenProtection({required bool enabled}) {
    return _guardPlugin(() async {
      final bool? ok = await _channel.invokeMethod<bool>(
        AegisPlatformChannelContract.methodSetScreenProtection,
        <String, Object?>{'enabled': enabled},
      );
      return ok ?? false;
    }, () => _fallback.setScreenProtection(enabled: enabled));
  }

  @override
  Future<NativeStepUpResponse> authenticateStepUp({
    required String localizedReason,
  }) {
    return _guardPlugin(() async {
      final Map<Object?, Object?>? raw = await _channel
          .invokeMapMethod<Object?, Object?>(
            AegisPlatformChannelContract.methodAuthenticateStepUp,
            <String, Object?>{'localizedReason': localizedReason},
          );
      if (raw == null) {
        return _fallback.authenticateStepUp(localizedReason: localizedReason);
      }
      return NativeStepUpResponse(
        status: StepUpAuthStatus.fromWire((raw['status'] ?? 'FAILED').toString()),
        factorType: (raw['factorType'] ?? 'unknown').toString(),
        message: (raw['message'] ?? '').toString(),
      );
    }, () => _fallback.authenticateStepUp(localizedReason: localizedReason));
  }

  @override
  Future<void> storeSecretKey({
    required String keyId,
    required String base64Key,
  }) {
    return _guardPlugin(
      () => _channel.invokeMethod<void>(
        AegisPlatformChannelContract.methodStoreSecretKey,
        <String, Object?>{'keyId': keyId, 'base64Key': base64Key},
      ),
      () => _fallback.storeSecretKey(keyId: keyId, base64Key: base64Key),
    );
  }

  @override
  Future<String?> readSecretKey({required String keyId}) {
    return _guardPlugin(
      () => _channel.invokeMethod<String>(
        AegisPlatformChannelContract.methodReadSecretKey,
        <String, Object?>{'keyId': keyId},
      ),
      () => _fallback.readSecretKey(keyId: keyId),
    );
  }

  @override
  Future<void> deleteSecretKey({required String keyId}) {
    return _guardPlugin(
      () => _channel.invokeMethod<void>(
        AegisPlatformChannelContract.methodDeleteSecretKey,
        <String, Object?>{'keyId': keyId},
      ),
      () => _fallback.deleteSecretKey(keyId: keyId),
    );
  }

  @override
  Future<bool> requestMicrophonePermission() {
    return _guardPlugin(() async {
      final bool? granted = await _channel.invokeMethod<bool>(
        AegisPlatformChannelContract.methodRequestMicPermission,
      );
      return granted ?? false;
    }, _fallback.requestMicrophonePermission);
  }

  @override
  Future<bool> startForegroundMicCapture({int maxDurationSeconds = 8}) {
    return _guardPlugin(() async {
      final bool? started = await _channel.invokeMethod<bool>(
        AegisPlatformChannelContract.methodStartMicCapture,
        <String, Object?>{'maxDurationSeconds': maxDurationSeconds},
      );
      return started ?? false;
    }, () => _fallback.startForegroundMicCapture(maxDurationSeconds: maxDurationSeconds));
  }

  @override
  Future<CapturedAudioPayload> stopForegroundMicCapture() {
    return _guardPlugin(() async {
      final Map<Object?, Object?>? raw = await _channel
          .invokeMapMethod<Object?, Object?>(
            AegisPlatformChannelContract.methodStopMicCapture,
          );
      if (raw == null) {
        return _fallback.stopForegroundMicCapture();
      }
      final String? b64 = raw['wavBase64']?.toString();
      final int sampleCount = (raw['sampleCount'] as num?)?.toInt() ?? 0;
      return CapturedAudioPayload(
        available: b64 != null && b64.isNotEmpty && sampleCount > 0,
        sampleRateHz: (raw['sampleRateHz'] as num?)?.toInt() ?? 16000,
        channels: (raw['channels'] as num?)?.toInt() ?? 1,
        sampleCount: sampleCount,
        wavBase64: b64,
      );
    }, _fallback.stopForegroundMicCapture);
  }

  @override
  Stream<MicStreamSample> micTelemetryStream() {
    return _micStreamChannel
        .receiveBroadcastStream()
        .map((Object? event) {
          if (event is Map<Object?, Object?>) {
            return MicStreamSample(
              rms: (event['rms'] as num?)?.toDouble() ?? 0.0,
              peak: (event['peak'] as num?)?.toDouble() ?? 0.0,
              elapsedMs: (event['elapsedMs'] as num?)?.toInt() ?? 0,
              sampleCount: (event['sampleCount'] as num?)?.toInt() ?? 0,
            );
          }
          return const MicStreamSample(rms: 0.0, peak: 0.0, elapsedMs: 0, sampleCount: 0);
        })
        .handleError((Object err, StackTrace st) {
          logDiagnostic(
            'AEGIS_AUDIO',
            'micTelemetryStream error',
            isError: true,
            error: err,
            stackTrace: st,
          );
        });
  }

  static final RegExp _bearerLogPattern = RegExp(
    r'\bBearer\s+[A-Za-z0-9._\-=+/]+',
    caseSensitive: false,
  );
  static final RegExp _kvSecretLogPattern = RegExp(
    r'\b(api[_-]?key|secret|password|passwd|passcode|access_token|refresh_token|signing_secret)\s*([:=])\s*([^\s,;]+)',
    caseSensitive: false,
  );
  static final RegExp _urlCredPattern = RegExp(r'(https?://[^:\s/@]+:)([^@\s/]+)(@)');
  static final RegExp _pemBlockPattern = RegExp(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----',
  );

  /// Redacts credential, bearer, private key, and URL password fragments from diagnostics.
  static String redactDiagnosticMessage(String text) {
    return text
        .replaceAll(_pemBlockPattern, '[REDACTED_PRIVATE_KEY]')
        .replaceAll(_bearerLogPattern, 'Bearer [REDACTED]')
        .replaceAllMapped(_urlCredPattern, (Match m) => '${m[1]}[REDACTED]${m[3]}')
        .replaceAllMapped(_kvSecretLogPattern, (Match m) => '${m[1]}${m[2]}[REDACTED]');
  }

  @override
  void logDiagnostic(
    String tag,
    String message, {
    bool isError = false,
    Object? error,
    StackTrace? stackTrace,
  }) {
    final StringBuffer sb = StringBuffer(redactDiagnosticMessage(message));
    if (error != null) sb.write(' | error=${redactDiagnosticMessage(error.toString())}');
    if (stackTrace != null) sb.write('\n$stackTrace');
    final String fullMessage = sb.toString();
    // Single log sink: send to native platform logger first; only fall back to
    // debugPrint on desktop/test where the MethodChannel plugin is absent.
    _channel
        .invokeMethod<void>(
          AegisPlatformChannelContract.methodLogDiagnostic,
          <String, Object?>{
            'tag': tag,
            'level': isError ? 'ERROR' : 'INFO',
            'message': fullMessage,
          },
        )
        .catchError((Object _) {
          debugPrint('[$tag] $fullMessage');
        });
  }

  @override
  Future<NativeInferenceResponse> runOnDeviceInference({
    required String modelId,
    required List<double> mono16kSamples,
    bool enroll = false,
  }) {
    return _guardPlugin(() async {
      final Map<Object?, Object?>? raw = await _channel
          .invokeMapMethod<Object?, Object?>(
            AegisPlatformChannelContract.methodRunLocalOnnx,
            <String, Object?>{
              'modelId': modelId,
              'samples': mono16kSamples,
              'enroll': enroll,
            },
          );
      if (raw == null) {
        return _fallback.runOnDeviceInference(
          modelId: modelId,
          mono16kSamples: mono16kSamples,
          enroll: enroll,
        );
      }
      return NativeInferenceResponse(
        available: raw['available'] == true,
        status: (raw['status'] ?? 'MODEL_UNAVAILABLE').toString(),
        score: (raw['score'] as num?)?.toDouble(),
        modelVersion: (raw['modelVersion'] ?? 'unavailable').toString(),
        message: (raw['message'] ?? '').toString(),
      );
    }, () => _fallback.runOnDeviceInference(
          modelId: modelId,
          mono16kSamples: mono16kSamples,
          enroll: enroll,
        ));
  }

  @override
  Future<void> releaseOnDeviceModels() {
    return _guardPlugin<void>(
      () => _channel.invokeMethod<void>(
        AegisPlatformChannelContract.methodReleaseLocalModels,
      ),
      _fallback.releaseOnDeviceModels,
    );
  }
  @override
  Future<void> savePreferences({
    required String localeCode,
    required bool useArabicIndicDigits,
    bool? cloudAnalysisConsent,
    bool? deepUrlInspectionConsent,
  }) {
    return _guardPlugin<void>(
      () => _channel.invokeMethod<void>(
        AegisPlatformChannelContract.methodSavePreferences,
        <String, Object?>{
          'localeCode': localeCode,
          'useArabicIndicDigits': useArabicIndicDigits,
          if (cloudAnalysisConsent != null)
            'cloudAnalysisConsent': cloudAnalysisConsent,
          if (deepUrlInspectionConsent != null)
            'deepUrlInspectionConsent': deepUrlInspectionConsent,
        },
      ),
      () => _fallback.savePreferences(
        localeCode: localeCode,
        useArabicIndicDigits: useArabicIndicDigits,
        cloudAnalysisConsent: cloudAnalysisConsent,
        deepUrlInspectionConsent: deepUrlInspectionConsent,
      ),
    );
  }

  @override
  Future<Map<String, Object?>> loadPreferences() {
    return _guardPlugin<Map<String, Object?>>(() async {
      final Map<Object?, Object?>? raw = await _channel
          .invokeMapMethod<Object?, Object?>(
            AegisPlatformChannelContract.methodLoadPreferences,
          );
      if (raw == null) return _fallback.loadPreferences();
      return <String, Object?>{
        for (final MapEntry<Object?, Object?> e in raw.entries)
          if (e.key != null) e.key.toString(): e.value,
      };
    }, _fallback.loadPreferences);
  }

  @override
  Future<Map<String, Object?>?> consumePendingQaIntent() {
    return _guardPlugin<Map<String, Object?>?>(() async {
      final Map<Object?, Object?>? raw = await _channel
          .invokeMapMethod<Object?, Object?>(
            AegisPlatformChannelContract.methodConsumeQaIntent,
          );
      if (raw == null) return null;
      return <String, Object?>{
        for (final MapEntry<Object?, Object?> e in raw.entries)
          if (e.key != null) e.key.toString(): e.value,
      };
    }, _fallback.consumePendingQaIntent);
  }

  @override
  Future<IncomingUrlPayload?> consumePendingIncomingUrl() {
    return _guardPlugin<IncomingUrlPayload?>(() async {
      final Map<Object?, Object?>? raw = await _channel
          .invokeMapMethod<Object?, Object?>(
            AegisPlatformChannelContract.methodConsumeIncomingUrl,
          );
      if (raw == null) return null;
      return IncomingUrlPayload.fromWire(<String, Object?>{
        for (final MapEntry<Object?, Object?> e in raw.entries)
          if (e.key != null) e.key.toString(): e.value,
      });
    }, _fallback.consumePendingIncomingUrl);
  }

  @override
  Future<bool> openUrlInExternalBrowser({required String url}) {
    return _guardPlugin<bool>(() async {
      final bool? opened = await _channel.invokeMethod<bool>(
        AegisPlatformChannelContract.methodOpenUrlExternal,
        <String, Object?>{'url': url},
      );
      return opened ?? false;
    }, () => _fallback.openUrlInExternalBrowser(url: url));
  }

  @override
  Future<VpnStatusPayload> getVpnStatus() {
    return _guardPlugin<VpnStatusPayload>(() async {
      final Map<Object?, Object?>? raw = await _channel
          .invokeMapMethod<Object?, Object?>(
            AegisPlatformChannelContract.methodGetVpnStatus,
          );
      if (raw == null) return _fallback.getVpnStatus();
      return VpnStatusPayload.fromWire(raw);
    }, _fallback.getVpnStatus);
  }

  @override
  Future<bool> requestVpnConsent() {
    return _guardPlugin<bool>(() async {
      final bool? granted = await _channel.invokeMethod<bool>(
        AegisPlatformChannelContract.methodRequestVpnConsent,
      );
      return granted ?? false;
    }, _fallback.requestVpnConsent);
  }

  @override
  Future<VpnStatusPayload> startLocalVpn() {
    return _guardPlugin<VpnStatusPayload>(() async {
      final Map<Object?, Object?>? raw = await _channel
          .invokeMapMethod<Object?, Object?>(
            AegisPlatformChannelContract.methodStartLocalVpn,
          );
      if (raw == null) return _fallback.startLocalVpn();
      return VpnStatusPayload.fromWire(raw);
    }, _fallback.startLocalVpn);
  }

  @override
  Future<VpnStatusPayload> stopLocalVpn() {
    return _guardPlugin<VpnStatusPayload>(() async {
      final Map<Object?, Object?>? raw = await _channel
          .invokeMapMethod<Object?, Object?>(
            AegisPlatformChannelContract.methodStopLocalVpn,
          );
      if (raw == null) return _fallback.stopLocalVpn();
      return VpnStatusPayload.fromWire(raw);
    }, _fallback.stopLocalVpn);
  }

  @override
  Future<bool> updateVpnBlocklist({required List<String> domains}) {
    return _guardPlugin<bool>(() async {
      final bool? ok = await _channel.invokeMethod<bool>(
        AegisPlatformChannelContract.methodUpdateVpnBlocklist,
        <String, Object?>{'domains': domains},
      );
      return ok ?? false;
    }, () => _fallback.updateVpnBlocklist(domains: domains));
  }

  @override
  Stream<Map<String, Object?>> vpnEventStream() {
    return _vpnEventsChannel
        .receiveBroadcastStream()
        .map((Object? event) {
          if (event is Map<Object?, Object?>) {
            return <String, Object?>{
              for (final MapEntry<Object?, Object?> e in event.entries)
                if (e.key != null) e.key.toString(): e.value,
            };
          }
          return const <String, Object?>{};
        })
        .handleError((Object err, StackTrace st) {
          logDiagnostic(
            'AEGIS_VPN',
            'vpnEventStream error',
            isError: true,
            error: err,
            stackTrace: st,
          );
        });
  }

  void setIntentHandlers({
    required Future<void> Function(Map<String, Object?> payload) onQaIntent,
    required Future<void> Function(IncomingUrlPayload payload) onIncomingUrl,
  }) {
    _channel.setMethodCallHandler((MethodCall call) async {
      if (call.arguments is! Map<Object?, Object?>) return;
      final Map<Object?, Object?> raw = call.arguments as Map<Object?, Object?>;
      final Map<String, Object?> converted = <String, Object?>{
        for (final MapEntry<Object?, Object?> e in raw.entries)
          if (e.key != null) e.key.toString(): e.value,
      };
      if (call.method == 'onQaIntent') {
        await onQaIntent(converted);
      } else if (call.method == 'onIncomingUrl') {
        final IncomingUrlPayload? incoming =
            IncomingUrlPayload.fromWire(converted);
        if (incoming != null) {
          await onIncomingUrl(incoming);
        }
      }
    });
  }
}

const String _configuredBackendUrl = String.fromEnvironment(
  'AEGIS_BACKEND_URL',
  defaultValue: BackendApiClient.defaultLoopbackUrl,
);

/// Builds a validated BackendApiClient from `AEGIS_BACKEND_URL` or returns null if invalid/non-HTTPS.
BackendApiClient? buildConfiguredBackendClient({
  String rawUrl = _configuredBackendUrl,
  PlatformHttpLogCallback? onLog,
}) {
  try {
    final String validated = BackendApiClient.validateBackendBaseUrl(rawUrl);
    return BackendApiClient(baseUrl: validated, onLog: onLog);
  } catch (err, st) {
    onLog?.call(
      'AEGIS_HTTP',
      'Rejected configured AEGIS_BACKEND_URL; cloud backend disabled cleanly',
      isError: true,
      error: err,
      stackTrace: st,
    );
    return null;
  }
}

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final MethodChannelNativeBridge bridge = MethodChannelNativeBridge();
  PureDartUrlClassifier urlClassifier = PureDartUrlClassifier();
  LocalDomainIntelligence domainIntel = LocalDomainIntelligence()
    ..addControlledTestDomains();
  try {
    final String weightsJson = await rootBundle.loadString(
      'assets/models/url_classifier_weights.json',
    );
    urlClassifier = PureDartUrlClassifier(
      weights: UrlClassifierWeights.fromJsonString(weightsJson),
    );
    bridge.logDiagnostic(
      'AEGIS_URL',
      'Loaded url_classifier_weights.json asset model=${urlClassifier.weights.modelVersion} thr=${urlClassifier.weights.threshold}',
    );
  } catch (err, st) {
    bridge.logDiagnostic(
      'AEGIS_URL',
      'Failed loading url_classifier_weights.json asset; using compiled default weights',
      isError: true,
      error: err,
      stackTrace: st,
    );
  }
  try {
    final String blocklistJson = await rootBundle.loadString(
      'assets/models/url_domain_blocklist.json',
    );
    domainIntel = LocalDomainIntelligence.fromJsonString(blocklistJson);
    bridge.logDiagnostic(
      'AEGIS_VPN',
      'Loaded url_domain_blocklist.json domains=${domainIntel.maliciousDomainCount}',
    );
  } catch (err, st) {
    bridge.logDiagnostic(
      'AEGIS_VPN',
      'Failed loading url_domain_blocklist.json asset; using controlled test domain only',
      isError: true,
      error: err,
      stackTrace: st,
    );
  }
  const AegisClock sharedClock = SystemAegisClock();
  final AegisAppState appState = AegisAppState(
    fusionRepository: LocalRiskFusionRepository(
      clock: sharedClock,
      onLog: bridge.logDiagnostic,
    ),
    platformBridge: bridge,
    urlClassifier: urlClassifier,
    domainIntel: domainIntel,
    clock: sharedClock,
    eventBus: AegisEventBus(clock: sharedClock, onLog: bridge.logDiagnostic),
    alertManager: AegisAlertManager(clock: sharedClock),
    backendApiClient: buildConfiguredBackendClient(
      rawUrl: _configuredBackendUrl,
      onLog: bridge.logDiagnostic,
    ),
  );
  await appState.loadSavedPreferences();
  await appState.syncVpnBlocklist();
  bridge.logDiagnostic(
    'AEGIS_FUSION',
    'AEGIS-X initialized; local fusion repository and MethodChannelNativeBridge active.',
  );
  runApp(AegisXApp(state: appState, bridge: bridge));
}

class AegisXApp extends StatefulWidget {
  const AegisXApp({super.key, required this.state, this.bridge});

  final AegisAppState state;
  final MethodChannelNativeBridge? bridge;

  @override
  State<AegisXApp> createState() => _AegisXAppState();
}

class _AegisXAppState extends State<AegisXApp> {
  int _tabIndex = 0;
  StreamSubscription<Map<String, Object?>>? _vpnSub;

  @override
  void initState() {
    super.initState();
    widget.bridge?.setIntentHandlers(
      onQaIntent: _applyQaIntent,
      onIncomingUrl: _applyIncomingUrl,
    );
    _vpnSub = widget.state.platformBridge.vpnEventStream().listen((
      Map<String, Object?> ev,
    ) async {
      await widget.state.handleVpnNativeEvent(ev);
      if (mounted) setState(() {});
    });
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      final Map<String, Object?>? pendingQa =
          await widget.bridge?.consumePendingQaIntent();
      if (pendingQa != null) {
        await _applyQaIntent(pendingQa);
      }
      final IncomingUrlPayload? pendingIncoming =
          await widget.bridge?.consumePendingIncomingUrl();
      if (pendingIncoming != null) {
        await _applyIncomingUrl(pendingIncoming);
      }
      await widget.state.refreshVpnStatus();
      if (mounted) setState(() {});
    });
  }

  @override
  void dispose() {
    _vpnSub?.cancel();
    super.dispose();
  }

  Future<void> _applyIncomingUrl(IncomingUrlPayload payload) async {
    if (!widget.state.onboardingCompleted) {
      await widget.state.completeOnboarding(
        voiceConsent: false,
        cloudConsent: false,
      );
    }
    await widget.state.handleIncomingUrlIntent(payload, checkRedirects: true);
    if (mounted) {
      setState(() {
        _tabIndex = 2;
      });
    }
  }

  Future<void> _applyQaIntent(Map<String, Object?> payload) async {
    final String? loc = payload['locale']?.toString();
    final String? url = payload['url']?.toString();
    final Object? rawTab = payload['tab'];
    final int? tab = rawTab is num ? rawTab.toInt() : null;

    if (loc == 'ar') {
      await widget.state.setLocale(AegisLocale.ar);
    } else if (loc == 'en') {
      await widget.state.setLocale(AegisLocale.en);
    }
    if (!widget.state.onboardingCompleted) {
      await widget.state.completeOnboarding(
        voiceConsent: false,
        cloudConsent: false,
      );
    }
    if (url != null && url.isNotEmpty) {
      await widget.state.inspectUrlLocally(url);
    }
    if (mounted) {
      setState(() {
        if (tab != null && tab >= 0 && tab < 5) {
          _tabIndex = tab;
        }
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final AegisStrings s = widget.state.strings;
    return MaterialApp(
      title: s.appTitle,
      theme: AegisTheme.buildLight(),
      darkTheme: AegisTheme.buildDark(),
      locale: Locale(widget.state.locale.languageCode),
      supportedLocales: const <Locale>[Locale('en'), Locale('ar')],
      localizationsDelegates: const <LocalizationsDelegate<dynamic>>[
        GlobalMaterialLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
      ],
      home: Directionality(
        textDirection: s.isRtl ? TextDirection.rtl : TextDirection.ltr,
        child: widget.state.pendingConfirmationReport != null
            ? UrlConfirmationScreen(
                state: widget.state,
                onLocaleToggled: () async {
                  await widget.state.toggleLocale();
                  if (mounted) setState(() {});
                },
                onResolved: () {
                  if (mounted) setState(() {});
                },
              )
            : (widget.state.onboardingCompleted
                  ? _buildMainShell(s)
                  : OnboardingConsentScreen(
                      state: widget.state,
                      onComplete: () => setState(() {}),
                    )),
      ),
    );
  }

  Widget _buildMainShell(AegisStrings s) {
    final List<Widget> tabs = <Widget>[
      SecurityDashboardScreen(state: widget.state),
      VoiceSecurityScreen(state: widget.state),
      UrlScannerScreen(state: widget.state),
      ThreatTimelineScreen(state: widget.state),
      PrivacySettingsScreen(
        state: widget.state,
        onLocaleToggled: () async {
          await widget.state.toggleLocale();
          if (mounted) setState(() {});
        },
        onArabicIndicToggled: (bool enabled) async {
          await widget.state.setArabicIndicDigits(enabled);
          if (mounted) setState(() {});
        },
        onConsentChanged: () {
          if (mounted) setState(() {});
        },
      ),
    ];

    return Scaffold(
      appBar: AppBar(title: Text(s.appTitle)),
      body: tabs[_tabIndex],
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tabIndex,
        onDestinationSelected: (int idx) => setState(() => _tabIndex = idx),
        destinations: <NavigationDestination>[
          NavigationDestination(
            icon: const Icon(Icons.shield_outlined),
            label: s.navDashboard,
          ),
          NavigationDestination(
            icon: const Icon(Icons.mic_none),
            label: s.navVoice,
          ),
          NavigationDestination(icon: const Icon(Icons.link), label: s.navUrl),
          NavigationDestination(
            icon: const Icon(Icons.timeline),
            label: s.navTimeline,
          ),
          NavigationDestination(
            icon: const Icon(Icons.privacy_tip_outlined),
            label: s.navPrivacy,
          ),
        ],
      ),
    );
  }
}
