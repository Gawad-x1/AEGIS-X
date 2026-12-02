# AEGIS-X — System-Wide URL Protection Audit

**Date:** 2026-12-02  
**Target Platform:** Flutter Mobile Client (`mobile/aegis_flutter`) + Android Native Kotlin (`com.aegisx.aegis_flutter`)  
**Target Physical Device:** Samsung Galaxy A56 5G (`SM-A566B`, serial `RKCY5005A2T`, Android `17`)  
**Status:** Pre-Implementation Audit (No source code modified prior to this document)

---

## 1. Current Architecture

AEGIS-X follows a local-first, privacy-preserving, order-agnostic cross-modal security architecture:

- **Flutter Client (`mobile/aegis_flutter/lib/`)**:
  - `domain/models/`: Canonical contract models `SecurityEvent` (`EventType`, `EventStatus`, `QualityStatus`, `PrivacyClassification`) and `FusionDecision` (`RiskLevel`, `RecommendedAction`, `SignalContribution`), mirroring `contracts/schemas/`.
  - `domain/repositories/`: Typed interfaces (`VoiceSecurityRepository`, `UrlSecurityRepository`, `RiskFusionRepository`, `PlatformSecurityRepository`) and typed result reports (`UrlInspectionReport`, `VoiceAnalysisReport`, `PlatformCapabilityMatrix`).
  - `data/`:
    - `url_classifier.dart`: Pure-Dart calibrated Logistic Regression URL classifier (`PureDartUrlClassifier`, `aegis-url-logreg-v1`) loading `assets/models/url_classifier_weights.json` (with compiled fallback weights).
    - `repositories/local_risk_fusion_repository.dart`: Deterministic 300-second sliding-window cross-modal fusion engine (`LocalRiskFusionRepository`), mirroring Python `BaselineFusionEngine`.
    - `repositories/backend_api_client.dart`: Optional consent-gated HTTP client (`POST /v1/url/inspect`, `/v1/voice/verify`, `/v1/auth/session`, `/health`, `DELETE /v1/profile`) via `http_get_io.dart` / `http_get_web.dart`.
  - `application/aegis_app_state.dart`: `AegisAppState` coordinates onboarding/consent, voice enrollment/verification, URL inspection (`inspectUrlLocally`), fusion updates, diagnostics, and locale/digit persistence.
  - `core/l10n/app_localizations.dart`: Bilingual EN (LTR) / AR (RTL) dictionary (`enStrings`/`arStrings` parity) with `\u2066...\u2069` bidi isolation and optional Arabic-Indic numerals.
  - `core/platform/aegis_platform_bridge.dart`: Abstract `NativePlatformBridge`, channel constants (`AegisPlatformChannelContract`), and `UnavailableNativePlatformBridge` fallback.
  - `features/aegis_screens.dart` & `main.dart`: `MethodChannelNativeBridge`, 5-tab Material 3 UI (`Dashboard`, `Voice Check`, `URL Scanner`, `Timeline`, `Privacy & Settings`), onboarding gate, and QA intent bootstrap.

- **Android Native Bridge (`mobile/aegis_flutter/android/app/src/main/kotlin/com/aegisx/aegis_flutter/`)**:
  - `MainActivity.kt`: Subclasses `FlutterFragmentActivity()`, attaches `AegisPlatformPlugin`, forwards intents via `plugin.handleIntent(intent)` in `configureFlutterEngine`, `onCreate`, and `onNewIntent`.
  - `AegisPlatformPlugin.kt`: Implements `MethodChannel` (`com.aegisx.security/platform`), `EventChannel` (`com.aegisx.security/mic_stream`), `FLAG_SECURE`, `filterTouchesWhenObscured`, `BiometricPrompt`, `AndroidKeyStore` AES-GCM key wrapping, `AudioRecord` 16 kHz capture, ONNX inference orchestration, diagnostics logging, `SharedPreferences` (`aegis_ui_prefs`), and QA extra ingestion (`aegis_qa_url`, `aegis_qa_locale`, `aegis_qa_tab`).
  - `AegisOnnxEngine.kt`: Embedded ONNX Runtime (`onnxruntime-android:1.32.0`) for `ecapa_tdnn.onnx` and `aasist.onnx`.

- **Python Reference Engine (`ai_engine/url/`)**:
  - Contains `parser.py` (`parse_and_canonicalize_url` with IDN/mixed-script homograph & obfuscated-IP detection), `features.py`, `ssrf.py` (`SsrfGuard` covering IPv4/IPv6 loopback, RFC1918, CGNAT, link-local, metadata, DNS rebinding), `resolver.py` (`SafeRedirectResolver`), `threat_intel.py` (`CompositeThreatIntel` / `LocalThreatFeedAdapter`), `classifier.py` (`UrlLexicalClassifier`), `inspector.py` (`SmartURLInspector`), and `ui_policy.py` (`evaluate_link_open_policy` enforcing `auto_open_permitted=False`).
  - Note: `docs/MASTER_PROMPT.md` is not present in the repository; design contracts reside in `docs/TASK_TRACKER.md`, `docs/architecture/system_architecture.md`, `docs/privacy/privacy_baseline.md`, and `docs/architecture/platform_capability_matrix.md`.

---

## 2. Existing URL Detection Capabilities

1. **Mobile On-Device Classifier (`PureDartUrlClassifier`)**:
   - Uses 15 lexical/host/protocol/shortener/payload features (`host_length_norm`, `dot_count_norm`, `subdomain_count_norm`, `host_entropy_norm`, `digit_ratio_host`, `hyphen_count_host_norm`, `is_punycode`, `is_ip_literal`, `is_http`, `has_userinfo`, `non_standard_port`, `suspicious_token_norm`, `high_risk_tld`, `is_free_hosting_or_shortener`, `has_executable_ext`).
   - Trained on domain-disjoint splits (`15,211` train / `3,218` val / `3,242` test) from PhishTank + OpenPhish (malicious) and Tranco Top-10k + public deep HTTPS links (benign) (`reports/url_model_metrics.json`, `seed=42`).
   - Validated test metrics at threshold `0.675`: `Precision=0.976328`, `Recall=0.851088`, `F1=0.909416`, `FPR=0.025535`, `ROC-AUC=0.955338`, `ECE=0.02054`; held-out deep-benign FPR `0.454545` (`n=11`, ablation recorded in `reports/url_ablation.json`).
2. **Mobile Pre-Checks (`AegisAppState.inspectUrlLocally`)**:
   - Rejects malformed URLs and non-`http`/`https` schemes as `BLOCKED` (`riskScore=1.0`, `URL_UNSAFE_OR_MALFORMED`).
   - Blocks static private/loopback/metadata hosts (`localhost`, `127.0.0.1`, `::1`, `169.254.169.254`, `10.*`, `192.168.*`, `.local`, `.internal`) as `BLOCKED` (`URL_SSRF_PRIVATE_TARGET`).
   - Optional cloud escalation (`POST /v1/url/inspect`) when `cloudAnalysisConsent == true`; fails over cleanly to `PureDartUrlClassifier`.

---

## 3. Existing Risk Classification & Thresholds

- **URL Thresholds (`aegis_app_state.dart`)**:
  - Malformed / unsafe scheme / SSRF private target -> `EventStatus.blocked`, `riskScore = 1.0`.
  - `EXECUTABLE_PAYLOAD_LINK` or classifier probability `>= 0.85` -> `EventStatus.malicious`, `riskScore = max(prob, 0.90)` for executables (`URL_ML_FLAGGED`).
  - `prob >= weights.threshold` (`0.675`) -> `EventStatus.suspicious` (`URL_ML_FLAGGED`).
  - `prob < 0.675` -> `EventStatus.unknown` (`URL_ML_UNVERIFIED` — strictly never labeled `BENIGN` without threat-intel/allowlist or deeper verification).
- **Local Risk Fusion (`LocalRiskFusionRepository`)**:
  - `urlInspection` weight = `0.35`.
  - Aggregated risk score thresholds: `>= 0.85 -> CRITICAL` (`REQUIRE_STEP_UP_AUTH`), `>= 0.65 -> HIGH` (`REQUIRE_STEP_UP_AUTH`), `>= 0.35 -> MEDIUM` (`REQUIRE_CHALLENGE`), `< 0.35 -> LOW` (`NONE`, or `INSUFFICIENT_EVIDENCE` if offline audio liveness is missing).
  - Cross-modal boost: `+0.15` if both an audio signal (`>= 0.50`) and a URL signal (`>= 0.50`) are active within the 300s window.

---

## 4. Existing Platform Communication Contracts

- **`MethodChannel` (`com.aegisx.security/platform`)**:
  - `getPlatformCapabilities`, `setScreenProtection`, `authenticateStepUp`, `storeSecretKey`, `readSecretKey`, `deleteSecretKey`, `requestMicrophonePermission`, `startForegroundMicCapture`, `stopForegroundMicCapture`, `runOnDeviceInference`, `releaseOnDeviceModels`, `logDiagnostic`, `savePreferences`, `loadPreferences`, `consumePendingQaIntent`.
  - Native-to-Flutter callback: `onQaIntent`.
- **`EventChannel` (`com.aegisx.security/mic_stream`)**:
  - Broadcasts foreground audio RMS/peak/elapsed/sampleCount telemetry.

---

## 5. Existing Android Permissions, Manifest, and Gradle Setup

- **`AndroidManifest.xml`**:
  - Permissions: `INTERNET`, `RECORD_AUDIO`, `USE_BIOMETRIC`.
  - Single activity: `.MainActivity` (`launchMode="singleTop"`, `exported="true"`), only `MAIN` + `LAUNCHER` intent filter.
  - No `<service>` declarations (no `VpnService`, no foreground service types).
  - No `ACTION_SEND` or `ACTION_VIEW` intent filters.
  - Note `android:allowBackup` is omitted (defaults to true in some templates, though keys use `AndroidKeyStore`).
- **`build.gradle.kts`**:
  - `compileSdk = flutter.compileSdkVersion`, `minSdk = 26`, `targetSdk = flutter.targetSdkVersion`.
  - `release`: `isMinifyEnabled = false`, `isShrinkResources = false`, `useLegacyPackaging = false`.
  - Dependencies: `androidx.biometric:1.1.0`, `androidx.core:core-ktx:1.13.1`, `onnxruntime-android:1.32.0`, `junit`/`androidx.test` instrumented dependencies. Note: no JUnit unit-test dependency (`testImplementation`) is currently configured in `build.gradle.kts` (`src/test/` does not exist yet).
- **`proguard-rules.pro`**: Keeps `ai.onnxruntime.**` and `com.aegisx.aegis_flutter.**`.

---

## 6. Existing Test Coverage

- **Flutter / Dart (`mobile/aegis_flutter/test/`)**:
  - `widget_test.dart`: Onboarding, dashboard `MODEL_UNAVAILABLE` & live `/health`, SSRF metadata block in URL tab, Arabic RTL toggle, ONNX voice-check UI flow.
  - `application/aegis_app_state_test.dart`: RTL toggle, onboarding consent gate, offline `MODEL_UNAVAILABLE`, URL SSRF & `UNKNOWN`, order-agnostic fusion parity, data deletion.
  - `application/fusion_and_url_paths_test.dart`: AASIST null, backend unreachable, backend success, URL scan logging & fusion.
  - `data/url_classifier_test.dart`: Packaged `url_classifier_weights.json` accuracy on real Tranco & PhishTank URLs + `LocalRiskFusionRepository` integration.
  - `l10n/arabic_localization_test.dart`: `enStrings`/`arStrings` key parity, fallback behavior, bidi isolation, Arabic-Indic digits, live EN->AR re-render without re-scanning, persistence.
  - `contracts/event_contract_test.dart`: Schema parity fixtures.
- **Android (`android/app/src/androidTest/`)**:
  - `AegisOnnxEngineInstrumentedTest.kt` and `AegisAudioRecordE2EInstrumentedTest.kt` (no unit tests in `src/test/` and no Intent / `VpnService` tests).
- **Tracker (`docs/TASK_TRACKER.md`)**:
  - `AX-703`, `AX-709`, `AX-710` in `Review`; `AX-1004`, `AX-708` in `Blocked`. Physical device `SM-A566B` (`RKCY5005A2T`) was re-attached on Android 17 at audit time.

---

## 7. Missing Capabilities (Gap Analysis)

1. **Android Link Interception**:
   - `MainActivity` / `AegisPlatformPlugin` ignores `Intent.ACTION_SEND` (`text/plain` `EXTRA_TEXT` URL extraction) and `Intent.ACTION_VIEW` (`http`/`https` URI or custom scheme / deep links).
   - `AndroidManifest.xml` has no `ACTION_SEND` share-sheet filter and no `ACTION_VIEW` filter (which must be conservative and opt-in / chooser-friendly, avoiding hijacking default browser behavior).
   - No shortened-URL / bounded SSRF-safe redirect inspection adapter on mobile (and no `redirectAnalysisComplete` / `domainOnly` / `recommendedAction` / `analysisScope` metadata on `UrlInspectionReport`).
2. **Android Local `VpnService`**:
   - No `VpnService` subclass in Kotlin (`BIND_VPN_SERVICE` permission, `VpnService.prepare()` official Android consent flow, TUN interface, packet parser/forwarder or local DNS sinkhole/SNI observer, notification/lifecycle handling, revocation `onRevoked()` handling, reboot/termination safety, other-VPN coexistence warning).
   - No persistent local domain intelligence / curated malicious domain blocklist packaged cleanly for fast packet/DNS/SNI lookup reusing `PureDartUrlClassifier` + domain intelligence.
   - Note on battery/tunnel scope: Implementing a user-space full-TCP/UDP NAT forwarder in pure Kotlin from scratch with high throughput and zero packet leaks is error-prone unless carefully scoped. An honest, rock-solid Android research `VpnService` architecture either:
     - **DNS-plus-route-targeted TUN inspection** (`addDnsServer("10.111.222.2")` + route for the virtual DNS endpoint + optional protected UDP/TCP socket relay for DNS queries on port 53, plus `addDisallowedApplication(packageName)` to prevent self-loops) OR full TUN packet parser for UDP/53 DNS and TCP/443 SNI inspection with safe socket protection. Let's analyze the cleanest, leak-free Android design in Section 9!
3. **URL Normalization & Classifier Extensions**:
   - Mobile `inspectUrlLocally` lacks: URL extraction from shared chat messages (e.g., WhatsApp `"Check this: https://..."`), trailing punctuation stripping, full RFC1918 (`172.16.0.0/12`), CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6 (`::ffff:`), obfuscated integer/hex/octal IPv4 parsing, `172.16/12` SSRF checks, IDN `xn--` / mixed-script homograph checks, sensitive query-parameter redaction (scrubbing `token`, `otp`, `password`, `code`, `secret`, `key`, `auth` before display/logging), and domain-only vs full-URL classification scope handling.
   - `UrlSecurityAssessment` / `UrlInspectionReport` lacks: `SAFE`, `SUSPICIOUS`, `HIGH_RISK`, `UNKNOWN`, `ERROR` decision tier mapping alongside `EventStatus`, `confidence`, `analysisScope` (`FULL_URL` vs `DOMAIN_ONLY`), `redirectAnalysisComplete`, `finalDestination`, and `timestampUtc`.
4. **Warning / Confirmation Screen & URL Protection Hub**:
   - Current `UrlScannerScreen` shows inline status text and has no dedicated **CONFIRM Warning Screen** (`Go Back / Block` default vs explicit `Continue Anyway`, showing original URL, normalized URL, final destination, risk level, detection reasons, redirect completeness, and domain-only disclosure, plus explicit user decision audit event).
   - No **URL Protection** UI section showing Link Interception status, Local VPN status, last detected threat, blocked count, warning count, recent protection events, Start/Stop VPN controls, and transparent Privacy & HTTPS limitation disclosure.

---

## 8. Integration Points

- **`AndroidManifest.xml`**: Declare `AegisVpnService` (`BIND_VPN_SERVICE`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS`), plus `ACTION_SEND` (`text/plain`) and conservative `ACTION_VIEW` (`http`/`https` default-category/browsable chooser only, non-verified App Link so default browser is never overridden).
- **`AegisPlatformPlugin.kt` & `MainActivity.kt`**:
  - Extend `handleIntent()` to parse `ACTION_SEND` (`EXTRA_TEXT`), `ACTION_VIEW` (`intent.dataString`), and existing `aegis_qa_*` extras, emitting `"onIncomingUrl"` / `"onVpnStateChanged"` / `"onVpnSecurityEvent"` over MethodChannel/EventChannel cleanly.
  - Handle Activity Result (`PluginRegistry.ActivityResultListener`) for `VpnService.prepare(activity)` consent dialog.
  - Expose new MethodChannel methods: `getVpnStatus`, `requestVpnConsent`, `startLocalVpn`, `stopLocalVpn`, `updateVpnBlocklist`, `consumePendingIncomingUrl`, `openUrlInExternalBrowser` (only after explicit user confirmation!).
- **Domain/Classifier Pipeline (`lib/data/url_normalizer.dart`, `url_classifier.dart`, `aegis_app_state.dart`)**:
  - Reuse `PureDartUrlClassifier` (`aegis-url-logreg-v1`) as the single ML classifier; wrap normalization, SSRF check, optional safe redirect check, local domain/feed intel, and `LocalRiskFusionRepository` ingestion inside `AegisAppState` and a clean domain/application pipeline.
  - Allow Kotlin `VpnService` to check a synchronized threat-intel/domain-blocklist + consult Flutter/Kotlin domain evaluator for observed DNS queries and TLS SNI hostnames without duplicating the logistic-regression model.

---

## 9. Technical Limitations & Android Constraints

1. **HTTPS Visibility**: Android `VpnService` operates at IP/UDP/TCP packet layer (Layer 3/4). Modern HTTPS encrypts HTTP paths, query strings, headers, and payloads. Without a user-installed MITM root CA (explicitly forbidden here), only destination IP/port, unencrypted DNS (UDP/TCP 53, unless DoH/DoT bypasses DNS53), and TLS ClientHello SNI (unless Encrypted ClientHello / ECH is used) can be observed — **never full HTTPS URLs**.
2. **Link Interception Scope on Android 12–17**:
   - Android does not allow an app to silently intercept links clicked inside third-party apps or force itself as default handler without user selection or verified domain ownership (`assetlinks.json`).
   - Supporting `ACTION_SEND` (`text/plain`) reliably intercepts URLs shared from messaging/browser apps via the OS Share Sheet. Supporting `ACTION_VIEW` (`http`/`https` without `autoVerify`) allows users to pick AEGIS-X in "Open with" / App Chooser without stealing default browser ownership.
3. **DNS-over-HTTPS (DoH) / Private DNS (`DNS-over-TLS`)**:
   - On Android 9+, if Private DNS (DoT port 853) or browser DoH (Chrome/Edge over HTTPS/HTTP3) is enabled, DNS queries bypass plain UDP/53 TUN inspection; TLS SNI still remains observable on TCP/443 unless ECH is active. This must be documented transparently in UI and `docs/SYSTEM_WIDE_URL_PROTECTION_LIMITATIONS.md`.
4. **Routing & Leak-Free VPN Design**:
   - Routing `0.0.0.0/0` without a complete userspace TCP/IP stack (NAT, retransmissions, congestion control, UDP timeouts, IPv6 `::/0`) would break user internet connectivity or drop packets.
   - Instead, we should evaluate two safe, leak-free Android approaches:
     - **Approach 1 (DNS-Scoped Local VPN Tunnel — Zero-Breakage Connectivity)**: Configure the `VpnService.Builder` with a virtual interface (`10.111.222.1/30`), route ONLY the virtual DNS server (`10.111.222.2/32`) through the TUN (`addDnsServer("10.111.222.2")`, `addRoute("10.111.222.2", 32)`), call `addDisallowedApplication(context.packageName)` so AEGIS-X's own sockets bypass the VPN cleanly, and handle UDP/53 IPv4 (and optional IPv6) DNS packets inside the VPN service using `protect()`-ed upstream DNS sockets (`8.8.8.8` / `1.1.1.1` / system DNS), answering blocked malicious domains deterministically with NXDOMAIN / `0.0.0.0` sinkhole while passing unknown/safe domains transparently with near-zero latency and battery impact!
     - Plus **Optional Full-Packet IPv4 TCP-443/UDP-53 Inspect Mode OR Transparent Scope Disclosure**: Wait — let's check Requirement B carefully:
       "The VPN implementation must accurately distinguish: IP address and destination port; DNS queries, when visible and supported; Domain information obtained from supported DNS observation; TLS SNI, only when technically observable; Full URL paths and query strings, which are generally unavailable inside encrypted HTTPS traffic without TLS interception."
       Notice! If we also want TLS SNI / destination IP+port packet parsing tested and usable (or testable against real packets / controlled routes), we MUST ensure normal traffic does NOT break on Android 17! Let's examine how we can support IPv4 DNS + IP+port/TLS SNI inspection cleanly without breaking user TCP sockets, OR parse IP/UDP/TCP/DNS/TLS-SNI in our Kotlin packet inspector (`AegisPacketInspector.kt`) AND run our DNS-scoped local VPN safely (plus optionally inspect protected local/bypassed socket or explain clearly why full userspace TCP NAT without tun2socks risks broken TCP flows vs DNS-routed VPN + tested packet parser!). Wait: can a VPN route DNS (`addRoute` DNS IP) + optionally intercept specific controlled CIDR or implement a lightweight TCP-relay forwarder? Writing a reliable pure-Kotlin userspace TCP state machine from scratch (handling SACK, window scaling, half-close FIN/RST, IPv6, HTTP/3 QUIC UDP/443) for arbitrary phone traffic in an interactive session almost always causes dropped connections on real Android phones! By contrast:
       1. A **pure Kotlin Packet & Protocol Inspector (`AegisPacketInspector`)** that parses IPv4/IPv6 headers, UDP/TCP destination IPs/ports, DNS wire-format QNAME queries & builds NXDOMAIN/sinkhole DNS responses, and parses TLS ClientHello SNI extensions (tested with unit tests + real byte payloads!), AND
       2. **`AegisVpnService`** routing virtual DNS (`addDnsServer` + `addRoute(..., 32)`) through the TUN with a `protect()`-ed upstream UDP forwarder, `addDisallowedApplication`, clean start/stop/revoke lifecycle, foreground notification, network-change awareness, and bounded LRU domain/event cache! Even better: we can also inspect and block configured test destination IPs (or route a controlled test sink CIDR if enabled) without risking breaking all normal TCP/QUIC traffic on Samsung SM-A566B! Let's double check Requirement 9 Scenario 3:
          "1. Request VPN permission. 2. Start protection. 3. Verify service status. 4. Test controlled DNS and destination traffic. 5. Verify known test-blocklist destinations are blocked. 6. Verify normal destinations remain accessible. 7. Stop protection. 8. Verify normal network connectivity."
       With DNS-routed `VpnService` (plus optional test-blocklist CIDR sinkhole routing for exact malicious test IPs!), DNS lookups for blocklisted phishing domains are intercepted cleanly in `VpnService`, logged as domain-level blocked events, and returned as `REFUSED`/`0.0.0.0` so Chrome/curl/apps cannot connect to them, while normal destinations resolve at native speed without TCP breakdown, and stopping protection tears down the TUN cleanly and restores system DNS! That guarantees Scenario 3 steps 1–8 work 100% reliably on the physical SM-A566B!

---

## 10. Implementation Plan

1. **Stage 1 — Audit Complete (`docs/SYSTEM_WIDE_URL_PROTECTION_AUDIT.md`)**.
2. **Stage 2 — URL Normalization, Domain-Only Scope & Risk Mapping (Dart)**:
   - Create `mobile/aegis_flutter/lib/data/url_normalizer.dart`:
     - Extract URLs cleanly from shared text (`ACTION_SEND` prose), strip trailing punctuation, enforce max length (`2048`), reject control chars/whitespace, reject unsupported schemes (`javascript:`, `file:`, `intent:`, `data:`, `ftp:`, etc.).
     - Normalize scheme/host/default ports/path traversal, detect IDN `xn--`, flag mixed-script homographs (Latin+Cyrillic/Greek), parse obfuscated IPv4 literals (hex/octal/integer), full SSRF guard (IPv4 loopback, RFC1918 `10/8`, `172.16/12`, `192.168/16`, link-local/metadata `169.254/16`, CGNAT `100.64/10`, IPv6 `::1`, `fc00::/7`, `fe80::/10`, `fd00:ec2::254`, IPv4-mapped `::ffff:`), redact sensitive query keys (`token`, `otp`, `password`, `passwd`, `pin`, `secret`, `code`, `auth`, `session`, `key`) before display/logging.
     - Add bounded SSRF-safe short-link / redirect inspection helper (`HttpClient` with `followRedirects = false`, max 5 hops, validating every `Location` hop against SSRF before connecting, max 5s timeout, marking offline/network errors honestly as incomplete rather than safe!).
     - Reuse `PureDartUrlClassifier` (`aegis-url-logreg-v1`) + bundled local malicious domain blocklist / threat intel adapter -> map cleanly to assessment risk levels (`SAFE`, `SUSPICIOUS`, `HIGH_RISK`, `UNKNOWN`, `ERROR`) + `EventStatus` + `analysisScope` (`FULL_URL` vs `DOMAIN_ONLY`) + `UserConfirmationDecision` (`PENDING_CONFIRMATION`, `BLOCKED_BY_USER`, `CONFIRMED_CONTINUE`, `NOT_REQUIRED`), feeding `LocalRiskFusionRepository` without ever auto-opening suspicious/high-risk/blocked URLs.
3. **Stage 3 — Android Kotlin Link Interception & `VpnService`**:
   - Create modular Kotlin files under `mobile/aegis_flutter/android/app/src/main/kotlin/com/aegisx/aegis_flutter/vpn/`:
     - `AegisPacketInspector.kt`: Pure-JVM-testable IPv4/UDP/TCP/DNS/TLS-SNI parser & DNS sinkhole response builder (zero Android dependencies -> unit-testable with JUnit!).
     - `DomainBlocklistMatcher.kt`: Thread-safe bounded domain blocklist & cache (`MAX_CACHE_ENTRIES = 1024`, subdomain suffix matching, privacy-safe event deduplication window).
     - `AegisVpnState.kt`: Thread-safe state model (`DISCONNECTED`, `CONNECTING`, `ACTIVE`, `REVOKED`, `ERROR`, counters, bounded event queue).
     - `AegisVpnService.kt`: Android `VpnService` implementing explicit consent enforcement, foreground notification (`NotificationChannel` on API 26+), `DISALLOW_SELF` (`addDisallowedApplication`), virtual DNS routing + protected upstream DNS relay, optional exact blocklist IP sinkhole routes, `onRevoked()`, connectivity loss handling, clean close on stop/task removal.
   - Update `AndroidManifest.xml`, `MainActivity.kt`, and `AegisPlatformPlugin.kt`:
     - Handle `ACTION_SEND` (`text/plain`) and conservative `ACTION_VIEW` (`http`/`https` chooser-only, non-`autoVerify`).
     - Implement VPN consent `ActivityResultListener`, start/stop/status/blocklist sync, EventChannel or MethodChannel callbacks for VPN events & incoming shared URLs, safe external browser launcher (called only after explicit user confirmation), and bounded diagnostics logging (`AEGIS_LINK`, `AEGIS_VPN`).
   - Add Gradle JUnit dependency (`testImplementation("junit:junit:4.13.2")`) so `src/test/kotlin/` tests run cleanly via `./gradlew testDebugUnitTest`.
4. **Stage 4 — Flutter UI, Confirmation Warning Screen, URL Protection Hub & EN/AR L10n**:
   - Update `app_localizations.dart` (`enStrings`/`arStrings` 100% key parity, RTL `\u2066...\u2069`, Arabic-Indic digits) for all URL Protection, VPN consent/privacy/HTTPS disclosure, domain-only evidence, and Warning Confirmation strings.
   - Add dedicated `UrlConfirmationScreen` (and Warning dialog/page flow): shows original URL, redacted/normalized URL, final destination, risk level (`SAFE`/`SUSPICIOUS`/`HIGH_RISK`/`UNKNOWN`/`ERROR`), detection reasons, redirect completeness flag, domain-only vs full-URL scope badge, default **`Go Back / Block`** primary button, secondary **`Continue Anyway`** requiring deliberate confirmation (never triggered on dismiss/back button!), and blocked/unopenable enforcement for `HIGH_RISK` / SSRF / malformed targets (or explicit high-friction step).
   - Add URL Protection card/section in `UrlScannerScreen` / `Dashboard` showing protection enabled/disabled, Link Interception active status, Local VPN status, last threat, blocked count, warning count, recent VPN/link security events, **Start Protection** (with transparent Pre-VPN Consent & Privacy Modal explaining permission, metadata observed, HTTPS path/query limitation, local-first processing, and optional backend behavior), and immediate **Stop Protection**.
5. **Stage 5 — Comprehensive Tests (Dart Unit/Widget/Integration + Kotlin JUnit + Regression)**:
   - Unit tests for normalization, scheme validation, domain extraction, IDN/punycode & homograph, shorteners, redirects, malformed/IP URLs, safe/suspicious/high-risk/unknown, domain-only evidence, fusion integration.
   - Kotlin JUnit tests for DNS/IP/TCP/TLS-SNI packet parsing, DNS sinkhole packet construction, domain blocklist matching, VPN state transitions & revocation handling, and `ACTION_SEND` / `ACTION_VIEW` intent extraction.
   - Flutter integration widget tests in both **EN (LTR)** and **AR (RTL)** for the full Received -> Normalized -> Classified -> Fused -> Warning Screen -> User Decision (`Go Back` & `Continue Anyway`) flow.
   - Run full regressions: `flutter analyze`, `flutter test`, `dart run test/application/aegis_app_state_test.dart`, Gradle `./gradlew testDebugUnitTest`, and `python -m pytest`.
6. **Stage 6 — Physical Device QA (`SM-A566B`, `RKCY5005A2T`) & Documentation**:
   - Build arm64 release APK (`flutter build apk --release --split-per-abi`), install on `RKCY5005A2T`, execute Scenarios 1–5 (including `ACTION_SEND` & `ACTION_VIEW`, Warning `Go Back` vs `Continue Anyway`, VPN consent + Start/Blocklist/Allow/Stop, offline mode, HTTPS scope verification, EN/AR screenshots).
   - Create `docs/SYSTEM_WIDE_URL_PROTECTION_ARCHITECTURE.md`, `docs/SYSTEM_WIDE_URL_PROTECTION_TEST_PLAN.md`, `docs/SYSTEM_WIDE_URL_PROTECTION_LIMITATIONS.md`; update `docs/TASK_TRACKER.md`, `README.md`, `docs/architecture/installation_and_incident_guide.md`, and `docs/privacy/privacy_baseline.md`.

---

## 11. Risks of Regressions

1. **Gradle Non-ASCII Workspace Path**: On Windows, `c:\Users\Ahmad\OneDrive\المستندات\AEGIS-X` contains Arabic characters which break Gradle/Kotlin builds unless mapped via `subst X: ...`. Mitigation: Always run Gradle/Flutter commands inside `X:\mobile\aegis_flutter`.
2. **Existing Voice/ONNX & Localization Tests**: Editing `AegisPlatformPlugin.kt`, `AegisAppState`, or `app_localizations.dart` could break existing QA Intent handling, ONNX callbacks, or `enStrings`/`arStrings` parity tests. Mitigation: Preserve all existing methods/extra keys (`aegis_qa_*`), reuse `AegisPlatformPlugin`, and validate parity/regression suites after every stage.
3. **Android 14–17 Foreground Service Requirements**: Declaring `VpnService` on modern Android requires proper `foregroundServiceType="specialUse"` (and `PROPERTY_SPECIAL_USE_FGS_SUBTYPE`) or non-FGS `VpnService` behavior; forgetting FGS manifest attributes can throw `SecurityException` / `MissingForegroundServiceTypeException` on Android 14–17 (`SM-A566B`). Mitigation: Properly declare `<service>` with `BIND_VPN_SERVICE` and follow Android 14–17 `VpnService` lifecycle without calling restricted FGS APIs needlessly, or declare `specialUse` properly and verify on physical Android 17 `SM-A566B`.
4. **Self-Loop VPN Traffic**: If AEGIS-X's own optional backend or redirect-resolver sockets route through its own `VpnService`, connections can deadlock or loop. Mitigation: Call `builder.addDisallowedApplication(packageName)` on every VPN session AND mark upstream DNS sockets with `VpnService.protect(socket)`.
