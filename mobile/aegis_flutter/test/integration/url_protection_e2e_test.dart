import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:aegis_flutter/application/aegis_app_state.dart';
import 'package:aegis_flutter/core/l10n/app_localizations.dart';
import 'package:aegis_flutter/core/platform/aegis_platform_bridge.dart';
import 'package:aegis_flutter/data/repositories/local_risk_fusion_repository.dart';
import 'package:aegis_flutter/domain/repositories/aegis_repositories.dart';
import 'package:aegis_flutter/features/aegis_screens.dart';
import 'package:aegis_flutter/main.dart';

class _E2EUrlProtectionBridge extends UnavailableNativePlatformBridge {
  _E2EUrlProtectionBridge() : super(platformLabel: 'android-17-test');

  final List<String> openedExternalUrls = <String>[];
  bool consentGranted = true;
  VpnStatusPayload currentVpn = const VpnStatusPayload(
    status: VpnProtectionStatus.disconnected,
    consentGranted: false,
  );
  // ignore: close_sinks
  final StreamController<Map<String, Object?>> vpnController =
      StreamController<Map<String, Object?>>.broadcast();

  @override
  Future<bool> openUrlInExternalBrowser({required String url}) async {
    openedExternalUrls.add(url);
    return true;
  }

  @override
  Future<VpnStatusPayload> getVpnStatus() async => currentVpn;

  @override
  Future<bool> requestVpnConsent() async => consentGranted;

  @override
  Future<VpnStatusPayload> startLocalVpn() async {
    currentVpn = const VpnStatusPayload(
      status: VpnProtectionStatus.active,
      consentGranted: true,
    );
    return currentVpn;
  }

  @override
  Future<VpnStatusPayload> stopLocalVpn() async {
    currentVpn = const VpnStatusPayload(
      status: VpnProtectionStatus.disconnected,
      consentGranted: true,
    );
    return currentVpn;
  }

  @override
  Future<bool> updateVpnBlocklist({required List<String> domains}) async =>
      domains.isNotEmpty;

  @override
  Stream<Map<String, Object?>> vpnEventStream() => vpnController.stream;
}

void main() {
  testWidgets(
    'Full link interception CONFIRM flow in EN & AR RTL: Go Back blocks, Continue Anyway opens only after explicit confirmation',
    (WidgetTester tester) async {
      final _E2EUrlProtectionBridge bridge = _E2EUrlProtectionBridge();
      final AegisAppState state = AegisAppState(
        fusionRepository: LocalRiskFusionRepository(),
        platformBridge: bridge,
      );
      await state.completeOnboarding(voiceConsent: false, cloudConsent: false);

      await tester.pumpWidget(AegisXApp(state: state));
      await tester.pumpAndSettle();

      // 1. Shared malicious phishing URL via ACTION_SEND triggers Confirmation Screen automatically
      await state.handleIncomingUrlIntent(
        const IncomingUrlPayload(
          rawUrl: 'Shared from chat: http://allegrolokalnie.pl-oferta847583.sbs/amd-ryzen-7-5800x3d/18795.',
          source: UrlDetectionSource.androidActionSend,
        ),
        checkRedirects: false,
      );
      await tester.pumpWidget(AegisXApp(state: state));
      await tester.pumpAndSettle();

      expect(find.byType(UrlConfirmationScreen), findsOneWidget);
      expect(find.textContaining('HIGH_RISK'), findsOneWidget);
      expect(bridge.openedExternalUrls, isEmpty);

      // Select default "Go Back / Block" -> must NOT open external browser
      await tester.tap(find.text('Go Back / Block'));
      await tester.pumpAndSettle();
      expect(bridge.openedExternalUrls, isEmpty);
      expect(find.byType(UrlConfirmationScreen), findsNothing);

      // 2. Suspicious shortener link via ACTION_VIEW -> switch live to Arabic RTL -> tap Continue Anyway
      await state.handleIncomingUrlIntent(
        const IncomingUrlPayload(
          rawUrl: 'https://bit.ly/demoShortLink',
          source: UrlDetectionSource.androidActionView,
        ),
        checkRedirects: false,
      );
      await state.setLocale(AegisLocale.ar);
      await tester.pumpWidget(AegisXApp(state: state));
      await tester.pumpAndSettle();

      expect(find.byType(UrlConfirmationScreen), findsOneWidget);
      expect(find.text(arStrings['warningScreenTitle']!), findsOneWidget);
      expect(find.textContaining(arStrings['tier_SUSPICIOUS']!), findsAtLeastNWidgets(1));

      await tester.tap(find.text(arStrings['continueAnywayAction']!));
      await tester.pumpAndSettle();
      expect(bridge.openedExternalUrls, equals(<String>['https://bit.ly/demoShortLink']));

      // 3. Hard-blocked SSRF URL disables Continue Anyway
      await state.handleIncomingUrlIntent(
        const IncomingUrlPayload(
          rawUrl: 'http://169.254.169.254/latest/meta-data/',
          source: UrlDetectionSource.androidActionView,
        ),
        checkRedirects: false,
      );
      await tester.pumpWidget(AegisXApp(state: state));
      await tester.pumpAndSettle();
      final OutlinedButton continueBtn = tester.widget<OutlinedButton>(
        find.widgetWithText(OutlinedButton, arStrings['continueAnywayAction']!),
      );
      expect(continueBtn.onPressed, isNull);
      await bridge.vpnController.close();
    },
  );

  testWidgets(
    'URL Protection section displays VPN consent disclosure before starting and supports Stop Protection',
    (WidgetTester tester) async {
      final _E2EUrlProtectionBridge bridge = _E2EUrlProtectionBridge();
      final AegisAppState state = AegisAppState(
        fusionRepository: LocalRiskFusionRepository(),
        platformBridge: bridge,
      );
      await state.completeOnboarding(voiceConsent: false, cloudConsent: false);

      await tester.pumpWidget(AegisXApp(state: state));
      await tester.pumpAndSettle();

      await tester.tap(find.text('URL Scanner'));
      await tester.pumpAndSettle();

      await tester.drag(find.byType(ListView), const Offset(0, -400));
      await tester.pumpAndSettle();

      expect(find.text('System-Wide URL Protection'), findsOneWidget);
      await tester.tap(find.text('Start Protection'));
      await tester.pumpAndSettle();

      // Pre-VPN privacy disclosure modal must appear before starting
      expect(find.text('Local VPN Consent & Privacy Disclosure'), findsOneWidget);
      expect(find.textContaining('HTTPS limits'), findsOneWidget);

      await tester.tap(find.text('Consent & Request OS VPN'));
      await tester.pumpAndSettle();
      expect(state.vpnStatus.status, VpnProtectionStatus.active);

      await tester.tap(find.text('Stop Protection'));
      await tester.pumpAndSettle();
      expect(state.vpnStatus.status, VpnProtectionStatus.disconnected);
      await bridge.vpnController.close();
    },
  );
}
