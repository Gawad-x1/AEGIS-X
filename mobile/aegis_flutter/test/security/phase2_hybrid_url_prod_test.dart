import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:aegis_flutter/application/aegis_app_state.dart';
import 'package:aegis_flutter/core/platform/aegis_platform_bridge.dart';
import 'package:aegis_flutter/data/repositories/backend_api_client.dart';
import 'package:aegis_flutter/data/repositories/local_risk_fusion_repository.dart';
import 'package:aegis_flutter/features/aegis_screens.dart';
import 'package:aegis_flutter/main.dart';

class _InMemoryPrefsBridge extends UnavailableNativePlatformBridge {
  _InMemoryPrefsBridge(this.backingStore) : super(platformLabel: 'android-test');

  final Map<String, Object?> backingStore;

  @override
  Future<void> savePreferences({
    required String localeCode,
    required bool useArabicIndicDigits,
    bool? cloudAnalysisConsent,
    bool? deepUrlInspectionConsent,
  }) async {
    backingStore['localeCode'] = localeCode;
    backingStore['useArabicIndicDigits'] = useArabicIndicDigits;
    if (cloudAnalysisConsent != null) {
      backingStore['cloudAnalysisConsent'] = cloudAnalysisConsent;
    }
    if (deepUrlInspectionConsent != null) {
      backingStore['deepUrlInspectionConsent'] = deepUrlInspectionConsent;
    }
  }

  @override
  Future<Map<String, Object?>> loadPreferences() async =>
      Map<String, Object?>.from(backingStore);
}

void main() {
  group('Phase 2 Consent Persistence & UI Controls', () {
    test('Consents default to false, persist across restarts, and gate deep inspection', () async {
      final Map<String, Object?> diskPrefs = <String, Object?>{};

      final AegisAppState firstRun = AegisAppState(
        fusionRepository: LocalRiskFusionRepository(),
        platformBridge: _InMemoryPrefsBridge(diskPrefs),
      );
      await firstRun.loadSavedPreferences();
      expect(firstRun.cloudAnalysisConsent, isFalse);
      expect(firstRun.deepUrlInspectionConsent, isFalse);
      expect(firstRun.canRunDeepUrlInspection, isFalse);

      // Attempting to enable deep inspection before cloud consent fails closed.
      await firstRun.setDeepUrlInspectionConsent(true);
      expect(firstRun.deepUrlInspectionConsent, isFalse);

      await firstRun.setCloudAnalysisConsent(true);
      await firstRun.setDeepUrlInspectionConsent(true);
      expect(firstRun.cloudAnalysisConsent, isTrue);
      expect(firstRun.deepUrlInspectionConsent, isTrue);
      expect(firstRun.canRunDeepUrlInspection, isTrue);

      // Simulate cold app restart using same persisted store.
      final AegisAppState restarted = AegisAppState(
        fusionRepository: LocalRiskFusionRepository(),
        platformBridge: _InMemoryPrefsBridge(diskPrefs),
      );
      await restarted.loadSavedPreferences();
      expect(restarted.cloudAnalysisConsent, isTrue);
      expect(restarted.deepUrlInspectionConsent, isTrue);

      // Disabling cloud consent must immediately disable & persist deep consent=false.
      await restarted.setCloudAnalysisConsent(false);
      expect(restarted.cloudAnalysisConsent, isFalse);
      expect(restarted.deepUrlInspectionConsent, isFalse);

      final AegisAppState thirdRun = AegisAppState(
        fusionRepository: LocalRiskFusionRepository(),
        platformBridge: _InMemoryPrefsBridge(diskPrefs),
      );
      await thirdRun.loadSavedPreferences();
      expect(thirdRun.cloudAnalysisConsent, isFalse);
      expect(thirdRun.deepUrlInspectionConsent, isFalse);
    });

    testWidgets('PrivacySettingsScreen toggles immediately update and disable dependent deep switch', (
      WidgetTester tester,
    ) async {
      final Map<String, Object?> diskPrefs = <String, Object?>{};
      final AegisAppState state = AegisAppState(
        fusionRepository: LocalRiskFusionRepository(),
        platformBridge: _InMemoryPrefsBridge(diskPrefs),
      );
      await state.loadSavedPreferences();

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: PrivacySettingsScreen(
              state: state,
              onLocaleToggled: () {},
              onArabicIndicToggled: (_) {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Cloud toggle off -> deep switch is disabled and off.
      final SwitchListTile deepTileBefore = tester.widget<SwitchListTile>(
        find.widgetWithText(SwitchListTile, state.strings.deepUrlConsentTitle),
      );
      expect(deepTileBefore.value, isFalse);
      expect(deepTileBefore.onChanged, isNull);

      // Enable cloud consent.
      await tester.tap(find.text(state.strings.cloudUrlConsentTitle));
      await tester.pumpAndSettle();
      expect(state.cloudAnalysisConsent, isTrue);
      expect(diskPrefs['cloudAnalysisConsent'], isTrue);

      // Now deep inspection toggle is interactive and can be enabled.
      await tester.tap(find.text(state.strings.deepUrlConsentTitle));
      await tester.pumpAndSettle();
      expect(state.deepUrlInspectionConsent, isTrue);
      expect(diskPrefs['deepUrlInspectionConsent'], isTrue);

      // Disabling cloud consent disables deep consent in UI and state.
      await tester.tap(find.text(state.strings.cloudUrlConsentTitle));
      await tester.pumpAndSettle();
      expect(state.cloudAnalysisConsent, isFalse);
      expect(state.deepUrlInspectionConsent, isFalse);
    });
  });

  group('Phase 2 Configurable Backend URL Validation', () {
    test('Rejects non-loopback HTTP, malformed URLs, credentials, query, and fragments', () {
      const List<String> invalidUrls = <String>[
        '',
        '   ',
        'not-a-url',
        'ftp://backend.example.com',
        'http://api.example.com',
        'http://192.168.1.50:8000',
        'http://10.0.2.2:8000',
        'https://' + 'user' + ':' + 'pass' + '@api.example.com',
        'https://api.example.com?token=1',
        'https://api.example.com#frag',
      ];
      for (final String bad in invalidUrls) {
        expect(
          () => BackendApiClient.validateBackendBaseUrl(bad),
          throwsArgumentError,
          reason: 'Expected $bad to be rejected',
        );
        expect(buildConfiguredBackendClient(rawUrl: bad), isNull);
      }
    });

    test('Accepts loopback HTTP default and production HTTPS URLs', () {
      expect(
        BackendApiClient.validateBackendBaseUrl(BackendApiClient.defaultLoopbackUrl),
        'http://127.0.0.1:8000',
      );
      expect(
        BackendApiClient.validateBackendBaseUrl('http://localhost:8000/'),
        'http://localhost:8000',
      );
      expect(
        BackendApiClient.validateBackendBaseUrl('https://api.aegisx.example/'),
        'https://api.aegisx.example',
      );
      expect(
        BackendApiClient.validateBackendBaseUrl('https://api.aegisx.example:8443/v1/'),
        'https://api.aegisx.example:8443/v1',
      );
      final BackendApiClient? prodClient = buildConfiguredBackendClient(
        rawUrl: 'https://api.aegisx.example',
      );
      expect(prodClient, isNotNull);
      expect(prodClient!.baseUrl, 'https://api.aegisx.example');
    });
  });
}
