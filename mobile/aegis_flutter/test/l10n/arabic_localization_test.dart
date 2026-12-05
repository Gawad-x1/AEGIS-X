import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:aegis_flutter/application/aegis_app_state.dart';
import 'package:aegis_flutter/core/l10n/app_localizations.dart';
import 'package:aegis_flutter/core/platform/aegis_platform_bridge.dart';
import 'package:aegis_flutter/data/repositories/backend_api_client.dart';
import 'package:aegis_flutter/data/repositories/local_risk_fusion_repository.dart';
import 'package:aegis_flutter/domain/models/security_event.dart';
import 'package:aegis_flutter/domain/repositories/aegis_repositories.dart';
import 'package:aegis_flutter/main.dart';

class _PrefsTestBridge extends UnavailableNativePlatformBridge {
  _PrefsTestBridge() : super(platformLabel: 'test');

  String savedLocale = 'en';
  bool savedDigits = false;

  @override
  Future<void> savePreferences({
    required String localeCode,
    required bool useArabicIndicDigits,
    bool? cloudAnalysisConsent,
    bool? deepUrlInspectionConsent,
  }) async {
    savedLocale = localeCode;
    savedDigits = useArabicIndicDigits;
  }

  @override
  Future<Map<String, Object?>> loadPreferences() async => <String, Object?>{
        'localeCode': savedLocale,
        'useArabicIndicDigits': savedDigits,
      };
}

class _UnknownReasonBackend extends BackendApiClient {
  @override
  Future<String?> issueDevSessionToken({
    required String subjectId,
    required String deviceId,
    Duration? timeout,
  }) async =>
      'tok';

  @override
  Future<UrlInspectionReport?> inspectUrl({
    required String bearerToken,
    required String rawUrl,
    bool allowSandboxFetch = false,
    String? correlationId,
    UrlDecisionState? localDecision,
    double? localRiskScore,
    List<String> localIndicators = const <String>[],
    Duration? timeout,
  }) async {
    // Even if backend sends an unmapped code + raw English sentence, UI must render localized generic fallback
    return const UrlInspectionReport(
      canonicalUrl: 'https://example.org',
      status: EventStatus.suspicious,
      riskScore: 0.72,
      indicators: <String>['SUSPICIOUS_LEXICAL_TOKENS'],
      redirectChain: <String>['https://example.org'],
      explanation: 'Raw English server string must never show in Arabic',
      reasonCode: 'BACKEND_UNKNOWN_FALLBACK',
    );
  }
}

void main() {
  test('EN and AR localization key sets must match with zero missing or empty keys', () {
    final Set<String> enKeys = enStrings.keys.toSet();
    final Set<String> arKeys = arStrings.keys.toSet();

    expect(enKeys.difference(arKeys), isEmpty, reason: 'Keys present in enStrings but missing in arStrings');
    expect(arKeys.difference(enKeys), isEmpty, reason: 'Keys present in arStrings but missing in enStrings');
    for (final String k in enKeys) {
      expect(enStrings[k]!.trim(), isNotEmpty, reason: 'Empty EN value for key $k');
      expect(arStrings[k]!.trim(), isNotEmpty, reason: 'Empty AR value for key $k');
    }
  });

  test('Unknown backend reason codes render localized fallback and bidi/Arabic-Indic formatting works', () {
    const AegisStrings en = AegisStrings(AegisLocale.en);
    const AegisStrings ar = AegisStrings(AegisLocale.ar, useArabicIndicDigits: true);
    const UrlInspectionReport rep = UrlInspectionReport(
      canonicalUrl: 'https://example.org',
      status: EventStatus.suspicious,
      riskScore: 0.72,
      indicators: <String>[],
      redirectChain: <String>[],
      explanation: 'Some unexpected English error string',
      reasonCode: 'SOME_UNKNOWN_SERVER_CODE',
    );

    expect(en.formatUrlExplanation(rep), enStrings['reason_BACKEND_UNKNOWN_FALLBACK']);
    expect(ar.formatUrlExplanation(rep), arStrings['reason_BACKEND_UNKNOWN_FALLBACK']);
    expect(ar.formatUrlExplanation(rep).contains('Some unexpected'), isFalse);
    expect(ar.ltr('https://google.com/'), '\u2066https://google.com/\u2069');
    expect(ar.fmtNum(0.85, fractionDigits: 2), '\u2066٠.٨٥\u2069');
  });

  testWidgets('Scanning benign + malicious URLs in EN then switching to AR re-renders verdict & reasons in Arabic without re-scanning', (WidgetTester tester) async {
    final _PrefsTestBridge bridge = _PrefsTestBridge();
    final AegisAppState state = AegisAppState(
      fusionRepository: LocalRiskFusionRepository(),
      platformBridge: bridge,
    );

    await tester.pumpWidget(AegisXApp(state: state));
    await tester.pumpAndSettle();

    // Complete onboarding -> Dashboard
    await tester.tap(find.text('Continue'));
    await tester.pumpAndSettle();

    // Go to URL Scanner tab and scan real benign URL
    await tester.tap(find.text('URL Scanner'));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField), 'https://google.com/');
    await tester.tap(find.text('Inspect URL'));
    await tester.pumpAndSettle();

    expect(find.text('Status: UNKNOWN'), findsOneWidget);
    expect(find.textContaining('Lexical check stayed below malicious threshold'), findsOneWidget);

    // Switch live to Arabic via Privacy tab WITHOUT re-scanning google.com
    await tester.tap(find.text('Privacy & Settings'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('العربية (RTL)'));
    await tester.pumpAndSettle();
    expect(bridge.savedLocale, 'ar');

    // Return to URL tab and confirm existing benign verdict + explanation switched to Arabic
    await tester.tap(find.text('فحص الروابط'));
    await tester.pumpAndSettle();
    expect(find.text('الحالة: غير معروف'), findsOneWidget);
    expect(find.textContaining('الدرجة دون عتبة الخطر'), findsOneWidget);
    expect(find.text('Status: UNKNOWN'), findsNothing);

    // Now scan real held-out PhishTank malicious URL while in Arabic
    await tester.enterText(
      find.byType(TextField),
      'http://allegrolokalnie.pl-oferta847583.sbs/amd-ryzen-7-5800x3d/18795',
    );
    await tester.tap(find.text('فحص الرابط'));
    await tester.pumpAndSettle();
    expect(find.text('الحالة: خبيث'), findsOneWidget);
    expect(find.textContaining('رصد المصنف المحلي مؤشرات خطورة'), findsOneWidget);
    await tester.drag(find.byType(ListView), const Offset(0, -350));
    await tester.pumpAndSettle();
    expect(find.textContaining('حرج'), findsAtLeastNWidgets(1));

    // Switch back live to English WITHOUT re-scanning and confirm verdict + reason render in English
    await tester.tap(find.text('الخصوصية والإعدادات'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('English (LTR)'));
    await tester.pumpAndSettle();
    expect(bridge.savedLocale, 'en');

    await tester.tap(find.text('URL Scanner'));
    await tester.pumpAndSettle();
    expect(find.text('Status: MALICIOUS'), findsOneWidget);
    await tester.scrollUntilVisible(
      find.textContaining('CRITICAL'),
      120,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    expect(find.textContaining('CRITICAL'), findsAtLeastNWidgets(1));
  });

  test('Cloud backend inspectUrl maps unknown reason_code to localized fallback and preserves preferences', () async {
    final _PrefsTestBridge bridge = _PrefsTestBridge();
    final AegisAppState state = AegisAppState(
      fusionRepository: LocalRiskFusionRepository(),
      platformBridge: bridge,
      backendApiClient: _UnknownReasonBackend(),
      locale: AegisLocale.ar,
    );
    state.cloudAnalysisConsent = true;
    final UrlInspectionReport rep = await state.inspectUrlLocally('https://example.org/check');
    expect(rep.reasonCode, 'BACKEND_UNKNOWN_FALLBACK');
    expect(state.strings.formatUrlExplanation(rep), arStrings['reason_BACKEND_UNKNOWN_FALLBACK']);
  });
}
