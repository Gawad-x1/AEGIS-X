# AEGIS-X — System-Wide URL Protection Test Plan

## 1. Test Scope

This plan validates **Link Interception (`ACTION_SEND`, `ACTION_VIEW`) + Android Local `VpnService` + Existing URL Classifier (`aegis-url-logreg-v1`) + Local Risk Fusion + Confirm Warning UX** across Dart unit tests, Flutter EN/AR integration widget tests, Android Kotlin JUnit tests, Android instrumentation tests, and physical Samsung Galaxy A56 5G (`SM-A566B`, Android 17) QA scenarios.

---

## 2. Automated Test Suites

### A. Dart Unit & Pipeline Tests (`mobile/aegis_flutter/test/`)
- `test/data/url_protection_pipeline_test.dart`:
  - Shared-text extraction (`ACTION_SEND` prose + trailing punctuation removal)
  - Canonicalization (`http`/`https` lowercase host, default port stripping, `..` path normalization)
  - Sensitive query parameter redaction (`token`, `otp`, `password`, `secret` -> `[REDACTED]`)
  - Scheme rejection (`javascript:`, `file:`, `intent:`) -> `ERROR` / `BLOCKED`
  - Malformed URLs & length bounds
  - SSRF checks: RFC1918 (`10.x`, `172.16.x`, `192.168.x`), loopback (`127.0.0.1`, `::1`), link-local / cloud metadata (`169.254.169.254`, `fd00:ec2::254`), CGNAT (`100.64/10`), obfuscated integer/hex/octal IPv4 (`2130706433`)
  - Mixed-script IDN homograph (`https://pаypal.com` Cyrillic `а`)
  - Unexpanded shortened URLs (`https://bit.ly/...`) -> `SUSPICIOUS` + `UNEXPANDED_SHORT_URL` + `redirectAnalysisComplete = false`
  - Bounded SSRF-guarded redirect resolution (`302 -> 127.0.0.1` caught safely)
  - Domain-only VPN evidence (`UrlAnalysisScope.domainOnly`, `DOMAIN_ONLY_INSPECTION`)
  - Risk tiers (`SAFE`, `SUSPICIOUS`, `HIGH_RISK`, `UNKNOWN`, `ERROR`) + `LocalRiskFusionRepository` integration
- `test/data/hybrid_url_intelligence_test.dart` & Python `tests/unit/test_hybrid_url_intelligence.py` (`contracts/fixtures/url_hybrid_decision_fixtures.json`):
  - Enforces 4 canonical decision states (`SAFE`, `SUSPICIOUS`, `MALICIOUS`, `UNKNOWN`) and strict `UNKNOWN != SAFE` invariant
  - Tests offline local `SAFE`/`SUSPICIOUS`/`MALICIOUS`/`UNKNOWN`, online confirmation & escalation, network timeouts preserving local results, threat-intel outage (`LOOKUP_FAILED`), empty reputation (`inconclusive` != `SAFE`), redirect loops (`REDIRECT_LOOP_DETECTED`), DNS rebinding SSRF redirect blocks, conflicting local/online evidence, and confidence separation
  - Widget verification confirming non-blocking preliminary local update, explicit local/online/incomplete status badges, and non-green `UNKNOWN` warning in EN (LTR) & AR (RTL)
- Existing regression suites:
  - `test/data/url_classifier_test.dart`
  - `test/application/fusion_and_url_paths_test.dart`
  - `test/application/aegis_app_state_test.dart`
  - `test/l10n/arabic_localization_test.dart`
  - `test/contracts/event_contract_test.dart`
  - `test/widget_test.dart`

### B. Flutter Integration Widget Tests
- `test/integration/url_protection_e2e_test.dart`:
  - `ACTION_SEND` shared phishing URL -> Normalized -> Classified -> Fused -> `UrlConfirmationScreen` -> **Go Back / Block** -> verified zero external browser invocation.
  - `ACTION_VIEW` shortened URL -> live switch to **Arabic (RTL)** -> verified all labels, risk tier, scope, and buttons render in Arabic -> **Continue Anyway** -> verified single explicit browser open handoff.
  - Hard-blocked SSRF target -> verified `Continue Anyway` disabled.
  - Pre-VPN Consent & Privacy Disclosure modal -> explicit consent -> `Start Protection` -> `ACTIVE` -> `Stop Protection` -> `DISCONNECTED`.

### C. Android Kotlin Unit & Instrumented Tests
- `android/app/src/test/kotlin/com/aegisx/aegis_flutter/UrlProtectionUnitTest.kt`:
  - IPv4/UDP DNS query parsing + synthetic `NXDOMAIN` (`RCODE=3`) response construction & checksum verification
  - Bounds-safe rejection of truncated/malformed packets
  - TLS ClientHello SNI hostname extraction
  - Domain blocklist exact & subdomain matching + bounded duplicate-event cooldown
  - `AndroidIntentUrlExtractor` for `ACTION_SEND` & `ACTION_VIEW`
  - `AegisVpnState` lifecycle transitions
- `android/app/src/androidTest/kotlin/com/aegisx/aegis_flutter/AegisIntentAndVpnInstrumentedTest.kt`:
  - Android `Intent` construction & extraction
  - APK-packaged `url_domain_blocklist.json` loading (`>= 1000` real phishing hosts)
  - `VpnService.prepare()` non-silent consent check

---

## 3. Physical Device Scenarios (`Samsung SM-A566B`, Android 17)

1. **Scenario 1 — Shared Malicious URL (`ACTION_SEND`)**: Share phishing URL -> verify normalization, classification (`HIGH_RISK`), `UrlConfirmationScreen`, tap **Go Back / Block** -> confirm browser NOT opened and `AEGIS_LINK` log recorded.
2. **Scenario 2 — User Confirmation (`ACTION_VIEW`)**: Trigger suspicious shortener via `ACTION_VIEW` -> verify `UrlConfirmationScreen`, tap **Continue Anyway** -> confirm explicit override logged and external browser invoked.
3. **Scenario 3 — Local VPN Lifecycle & DNS Blocking**: Request Android OS VPN consent dialog -> approve -> verify `ACTIVE` status & notification -> verify `phishing.test.aegisx.invalid` DNS blocked (`NXDOMAIN`) while normal domain remains reachable -> tap **Stop Protection** -> confirm normal connectivity intact.
4. **Scenario 4 — HTTPS Limitations**: Confirm `UrlProtectionEvent` from VPN carries `DOMAIN_ONLY` scope and that encrypted paths/queries are never claimed or logged.
5. **Scenario 5 — Offline Operation**: Disconnect Wi-Fi/LTE -> inspect unknown/shortened/malicious URLs -> confirm offline classifier & local blocklist continue functioning and unavailable redirect checks stay `redirectAnalysisComplete = false` / `UNKNOWN` rather than `SAFE`.
