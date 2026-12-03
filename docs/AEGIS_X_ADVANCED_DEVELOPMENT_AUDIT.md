# AEGIS-X — Advanced Development & Security Audit (Phase 1)

**Audit Date:** 2026-12-03  
**Repository:** `c:\Users\Ahmad\OneDrive\المستندات\AEGIS-X`  
**Research Title:** Sequence-Independent Cross-Modal Zero-Trust Defense Framework Against Deepfake Vishing, Malicious URLs, and Overlay-Based Financial Fraud  
**Audit Policy:** Strict source- and test-verified audit only. No application source code was modified during Phase 1.

---

## 1. Current Repository & Architecture Overview

AEGIS-X is structured into five primary subsystems bound by shared versioned JSON Schemas & OpenAPI 3.1 contracts (`contracts/`):

1. **Contracts (`contracts/`)**: Canonical `SecurityEvent` & `FusionDecision` JSON Schema `v1.0.0`, cross-language parity fixtures (`contracts/fixtures/`), and OpenAPI 3.1 spec (`aegis_x_api.yaml`).
2. **Python Core AI & Fusion Engine (`ai_engine/`)**:
   - **Event & Fusion Core (`ai_engine/fusion/`)**: `EventIngestor`, `EventNormalizer` (UTC + evidence fingerprint + secret redaction), `EventDeduplicator` (`10,000` max entries, `900s` TTL), `SlidingWindowStore` (`300s` window, `60s` late grace, `30s` future skew, max `500` events/bucket), `BaselineFusionEngine` (weighted risk aggregation + safety floor + cross-modal boost), `CalibrationConfig`, `PermutationEvaluator`, `AlertManager`, and `ExplanationEngine` (`ai_engine/explainability/explainer.py`).
   - **Audio & Biometrics (`ai_engine/audio/`)**: `preprocessing/` (16 kHz mono decoder, quality gate), `speaker_verification/` (`SpeechBrain` ECAPA-TDNN `192-D`, AES-GCM storage), `anti_spoofing/` (`ClovaAI` AASIST + RawNet2 research baseline + replay adapter), `liveness/` (bilingual EN/AR `ChallengeGenerator` using MS-Arabic words, `AsrEngine` / Whisper Tiny backend adapter, `step_up.py`, `voice_decision.py`).
   - **URL Intelligence (`ai_engine/url/`)**: `parser.py` (IDN/punycode + mixed-script homograph + obfuscated IP), `features.py` (Shannon entropy, Levenshtein brand typosquatting, shorteners, executable suffixes), `ssrf.py` (IPv4/IPv6 + CGNAT + DNS rebinding per hop), `resolver.py`, `threat_intel.py` (`LocalThreatFeedAdapter`, `OpenPhishFeedAdapter`, `UrlHausFeedAdapter`), `classifier.py`, `sandbox.py`, `inspector.py` (`SmartURLInspector`), and `ui_policy.py` (`evaluate_link_open_policy`).
3. **Optional FastAPI Backend (`backend/app/`)**: JWT session auth (`PyJWT` + dev-token gate), rate limiter, log redactor, SQLite/SQLAlchemy minimal persistence, isolated voice & URL verification routes (`/v1/voice/*`, `/v1/url/inspect`, `/v1/events`, `/v1/fusion/evaluate`, `DELETE /v1/profile`), offline fallback helper.
4. **Flutter Mobile Client (`mobile/aegis_flutter/lib/`)**:
   - Clean architecture (`domain/`, `data/`, `application/`, `core/`, `features/`).
   - Pure-Dart calibrated Logistic Regression URL classifier (`PureDartUrlClassifier`, `aegis-url-logreg-v1`), `AegisUrlNormalizer`, `LocalDomainIntelligence` (`2,000` OpenPhish/PhishTank domains + controlled `.invalid` QA host), bounded SSRF-safe `HEAD` redirect follower (`url_redirect_resolver*.dart`), `LocalRiskFusionRepository`, EN/AR RTL localization (`app_localizations.dart`), `UrlConfirmationScreen`, and `UrlProtectionSection`.
5. **Native Bridges (`mobile/aegis_flutter/android/` & `ios/`)**:
   - **Android (Kotlin)**: `AegisOnnxEngine.kt` (`ecapa_tdnn.onnx` + `aasist.onnx` via `onnxruntime-android:1.32.0`, 16-KB ELF compliant), `AegisPlatformPlugin.kt` (`BiometricPrompt`, `AndroidKeyStore`, `FLAG_SECURE`, `filterTouchesWhenObscured`, `AudioRecord` 16 kHz, `SharedPreferences`), `AndroidIntentUrlExtractor.kt` (`ACTION_SEND` + chooser-only `ACTION_VIEW`), and `AegisVpnService.kt` + `AegisPacketInspector.kt` + `DomainBlocklistMatcher.kt`.
   - **iOS (Swift)**: `AegisPlatformPlugin.swift` (`LocalAuthentication`, Keychain, app-switcher blur overlay, honest `MODEL_UNAVAILABLE` for ONNX).

---

## 2. Existing vs. Partially Implemented vs. Missing Capabilities

| Area | Implemented & Verified | Partially Implemented / Caveated | Missing / Not Implemented |
|---|---|---|---|
| **Event-Driven Core & Fusion** | `BaselineFusionEngine`, deduplication, late events, `AlertManager`, 24-permutation test (`test_fusion_permutations.py`), Dart `LocalRiskFusionRepository` (`fusion_and_url_paths_test.dart`). | Dart `LocalRiskFusionRepository` lacks full `SlidingWindowStore` grace/skew parity, `AlertManager` cooldown parity, and adaptive risk calibration. | **Threat Campaign Correlation** (domain/infrastructure clustering), **Adaptive Risk Threshold Engine** with validated drift/FP feedback bounds, **Unified Warning Engine** (`Informational`..`Critical`) across modules, **Financial Fraud Risk Engine** dedicated correlator; **DTH-GAT** blocked (`AX-1108`). |
| **Voice & Deepfake Defense** | Backend ECAPA-TDNN + AASIST + Whisper Tiny (`test_full_voice_workflow_e2e.py`, 8 scenarios). Android ONNX ECAPA + AASIST parity verified; `MODEL_UNAVAILABLE` enforced when absent. | Challenge generator supports English & MSA Arabic (`_ARABIC_WORDS`), NOT **Egyptian Arabic** phonetic/lexical variants or noise-robustness/codec degradation benchmarks. | **On-device Mobile ASR (`AX-708`)** (`NOT_IMPLEMENTED_ON_MOBILE`, blocked on real audio + latency gate); **VoxCeleb1/ASVspoof2019/2021 benchmarks** (`TBD`, corpora missing at `C:\datasets\`); **iOS ONNX Runtime** inference (`MODEL_UNAVAILABLE`). |
| **URL & Phishing Defense** | Python `SmartURLInspector` + SSRF + typosquatting + OpenPhish/URLhaus adapters; Mobile `AegisUrlNormalizer` + `PureDartUrlClassifier` (`aegis-url-logreg-v1`, test `F1=0.9094`) + `url_domain_blocklist.json` (`2,000` hosts). | Mobile `PureDartUrlClassifier` lacks brand Levenshtein typosquatting parity (`_detect_brand_typosquat` only in Python), domain age/WHOIS/RDAP, and TLS certificate metadata checks. Backend `UrlClassifierConfig.is_placeholder=True` preserved. Mobile deep-benign subset small (`n=11`, FPR `0.4545`). | **QR Code Security Module** (camera scanner, EMVCo/payment QR parser, QR redirect preview); **Certificate / DNS-over-Network enrichment** in isolated backend worker; larger balanced deep-path benign URL dataset. |
| **System-Wide Link & VPN Protection** | Android `ACTION_SEND` + chooser-only `ACTION_VIEW` (`AndroidIntentUrlExtractor`), `UrlConfirmationScreen` (`CONFIRM`), `AegisVpnService` (DNS UDP/53 + `NXDOMAIN` block + protected upstream relay), `UrlProtectionUnitTest`, `AegisIntentAndVpnInstrumentedTest`. | `AegisVpnService` extracts TLS SNI in `AegisPacketInspector` (unit-tested), while live TUN routing scopes strictly to virtual DNS (`10.111.222.2/32`) to preserve native TCP/QUIC stability. Interactive OS VPN consent tap on `SM-A566B` awaits manual confirmation. | Automated physical UI testing of interactive VPN consent & live browser DNS traffic on `SM-A566B`; iOS `NEPacketTunnelProvider` / Share Extension (`iOS` currently has zero link-interception or VPN extensions). |
| **Overlay & Accessibility Security** | AEGIS-X window-level `FLAG_SECURE` + `filterTouchesWhenObscured` (`AX-805`). | None for third-party app risk profiling. | **Advanced Overlay & Accessibility Threat Detection Module** (querying installed/enabled Accessibility services, `SYSTEM_ALERT_WINDOW` / `BIND_ACCESSIBILITY_SERVICE` / screen-projection / `READ_SMS` permission combinations into contextual App Risk Profiles). |
| **Scam Conversation Intelligence** | None. | Bilingual MSA/EN challenge phrases only. | **Scam Conversation Intelligence Module** (contextual multi-signal detector for urgency, impersonation, OTP solicitation, remote-control RAT lures, money transfer pressure in EN, MSA Arabic, and Egyptian Arabic). |
| **Dashboard & Timeline UI** | `SecurityDashboardScreen`, `ThreatTimelineScreen`, `UrlProtectionSection`, `UrlConfirmationScreen`, EN/AR RTL parity. | `ThreatTimelineScreen` displays raw event list + single latest `FusionDecision` (`AX-710`); no user dismissal/confirmation timeline markers, no incident grouping, no overlay/scam/QR cards. | Rich **Unified Security Dashboard & Chronological Incident Timeline** (active threats, module attributions, user action audit trail, filterable history). |
| **Offline & Security Storage** | Offline URL ML + blocklist + ECAPA/AASIST ONNX + `AndroidKeyStore` AES-GCM / iOS Keychain key wrapping. | `timelineEvents` and `protectionEvents` reside only in memory (`_eventsById`), lost on app restart; no persistent encrypted local audit log; `flutter_secure_storage` / `sqflite` / SQLCipher not added (keeps deps minimal). | **Persistent Encrypted Local Event History & Connectivity Sync Queue**, **App Biometric Lock** gate on app launch/resume, **Tamper-Resistant Hash-Chained Audit Log**. |
| **iOS Implementation** | `AegisPlatformPlugin.swift` (`LocalAuthentication`, Keychain, app-switcher blur, honest capability matrix). | Cannot build/test on current Windows host (requires macOS + Xcode). | Swift `AudioRecord` / `AVAudioEngine` mic capture wiring (`MethodChannel` parity missing for `startForegroundMicCapture`, `savePreferences`, `loadPreferences`, `ACTION_SEND`/`ShareExtension`, `openUrlInExternalBrowser`), iOS ONNX pod integration. |

---

## 3. Architectural Weaknesses, Duplications & Technical Risks

1. **Classifier & Normalizer Divergence (Python vs. Dart)**: `ai_engine/url/features.py` includes Levenshtein brand typosquatting, whereas `mobile/aegis_flutter/lib/data/url_classifier.dart` uses 15 host/scheme Logistic Regression features (`aegis-url-logreg-v1`) without brand-similarity indicators. Risk: brand lookalike URLs on clean TLDs may score `< 0.675` offline.
2. **Android vs. iOS MethodChannel Parity Drift**: `AegisPlatformPlugin.kt` implements 20+ methods (`startForegroundMicCapture`, `runOnDeviceInference`, `savePreferences`, `loadPreferences`, `requestVpnConsent`, `startLocalVpn`, `logDiagnostic`), whereas `AegisPlatformPlugin.swift` implements only 7 methods (`getPlatformCapabilities`, `setScreenProtection`, `authenticateStepUp`, `storeSecretKey`, `readSecretKey`, `deleteSecretKey`, `runOnDeviceInference` stub). Calling unimplemented methods on iOS silently triggers `MissingPluginException` fallbacks (`UnavailableNativePlatformBridge`)!
3. **Ephemeral In-Memory Security Timeline**: `LocalRiskFusionRepository` stores events only in memory (`_eventsById`), losing forensic/incident timeline continuity on Android process death.
4. **Inconsistent Offline vs. Cloud Risk Calibration**: Offline unverified URLs keep `EventStatus.unknown`, yet `LocalRiskFusionRepository` ingests their raw classifier probability (`riskScore: 0.668`) directly into window scoring — causing an unverified benign deep URL with `prob = 0.668` to produce `FusionDecision.riskLevel = HIGH` (`>= 0.65`) even though its URL status is `UNKNOWN`! (Observed directly in `reports/device_run_url_fusion.log` line 14: `status=UNKNOWN risk=0.668879` -> `Fusion riskLevel=HIGH`). This weighting calibration discrepancy needs remediation in Phase 2/6.
5. **Dual Log Emission Noise**: `MethodChannelNativeBridge.logDiagnostic` prints via Dart `debugPrint` (`flutter` tag) AND forwards via `MethodChannel("logDiagnostic")` (`AEGIS_*` tag), producing two `logcat` lines per logical event.
6. **`FLAG_SECURE` vs. QA Evidence Capture**: `FLAG_SECURE` (`AX-805`) blacks out `adb screencap` on physical `SM-A566B`, preventing automated visual RTL screenshot audits unless tested via Flutter golden/widget tests or an explicit debug-only manifest/build flag (never in release).
7. **OneDrive / Non-ASCII Path & Missing Local Linters**: `c:\Users\Ahmad\OneDrive\المستندات\AEGIS-X` breaks Gradle unless mapped to `subst X:`. `ruff` and `mypy` configured in `.github/workflows/ci.yml` are not installed in local Windows `PATH` (`C:\Python314`).

---

## 4. Dependency Versions, Security-Sensitive Files & Repository Hygiene

### Dependency Inventory
- **Python (`pyproject.toml`, verified on Python `3.14.10`)**: `pydantic >=2.6.0` (`2.14.0` installed), `PyYAML >=6.0.0` (`6.0.3`), `fastapi >=0.115.0` (`0.162.7`), `torch >=2.3.0` (`2.12.0`), `torchaudio >=2.3.0` (`2.11.1`), `transformers >=4.40.0`, `httpx` (`0.28.1`), `PyJWT`, `cryptography` (`48.0.0`), `pytest` (`9.0.3`).
- **Flutter / Dart (`pubspec.yaml`, `pubspec.lock`)**: `Flutter 3.41.7`, `Dart SDK 3.11.5`; dependencies strictly minimal (`flutter`, `flutter_localizations`, `flutter_test`, `intl 0.20.2`). Zero heavy third-party Flutter plugins.
- **Android (`build.gradle.kts`, `gradle-wrapper.properties`)**: Gradle `9.4.1`, AGP `8.11.1`, Kotlin `2.2.20`, `minSdk = 26`, `androidx.biometric:biometric:1.1.0`, `androidx.core:core-ktx:1.13.1`, `com.microsoft.onnxruntime:onnxruntime-android:1.32.0`, `junit:4.13.2`, `org.json:20240303`. Note `build.gradle.kts` still uses deprecated `kotlinOptions { jvmTarget = ... }`.

### Git & Security-Sensitive File Audit
- `git init` was run on `2026-12-02`; currently **`On branch master` with `No commits yet`** (`15` untracked root items).
- **Sensitive files found on disk (values NOT inspected/printed)**:
  - `mobile/aegis_flutter/android/key.properties` — ignored by `.gitignore`.
  - `mobile/aegis_flutter/android/app/aegis-release.jks` — ignored by `.gitignore` (`*.jks`).
- **Large / Binary Directories (all excluded from Git by `.gitignore`)**:
  - `mobile/aegis_flutter/build/`: **`5,457.73 MB`** (Gradle/APK build caches).
  - `models/`: **`784.62 MB`** (Whisper Tiny TF/PyTorch/Safetensors/Flax/INT8 ONNX, ECAPA, AASIST checkpoints).
  - `mobile/aegis_flutter/android/app/src/main/assets/models/`: **`81.94 MB`** (`ecapa_tdnn.onnx`, `aasist.onnx`).
  - `research/evaluation/onnx_reports/optimized_candidates/`: **`63.47 MB`** (`*.onnx`).
  - `data/`: **`7.97 MB`** (`data/url/` PhishTank, OpenPhish, Tranco feeds).
  - `reports/`: **`1.65 MB`** (`reports/device_run_url_fusion.log`, metrics JSONs, black `FLAG_SECURE` PNGs).

---

## 5. Recommended Implementation Priorities (12-Phase Evolution)

1. **Immediate Quick Win (Phase 2 — Event-Driven Core + Fusion Calibration)**: Fix `UNKNOWN` URL score inflation in `LocalRiskFusionRepository`, add shared `DecisionSeverity` (`Informational`..`Critical`), port bounded `SlidingWindowStore` + `AlertManager` cooldown parity to Dart, and publish an internal event bus so every threat triggers immediate protection before cross-modal correlation.
2. **High-Value Audio Integrity (Phase 3)**: Add Egyptian Arabic phonetic/token normalization for ASR/liveness challenges, codec/noise robustness evaluation harness, and clear VoxCeleb1/ASVspoof runbook readiness (honest `TBD` until corpora mounted).
3. **Complete Phishing & QR Chain (Phase 4 & Phase 7)**: Port brand typosquatting & DNS/cert intelligence hooks into URL Explainability Engine, add QR security parser (camera/image/EMVCo payment QR preview), and add Scam Conversation Intelligence (EN + MSA + Egyptian Arabic contextual multi-factor scoring).
4. **Android Endpoint Context (Phase 5 & Phase 8)**: Add privacy-respecting Android Overlay/Accessibility/Remote-Control contextual App Risk Profiler (`PackageManager` + enabled `AccessibilityServiceInfo` + risk-combination scoring — never labeling benign accessibility apps malicious), upgrade `ThreatTimelineScreen` & Dashboard with user-decision audit trail and Biometric App Lock.
5. **Hardening, Offline Persistence, Physical QA & iOS Parity (Phase 6, 9, 10, 11, 12)**: Encrypted local persistence, hash-chained audit events, ONNX INT8 latency/accuracy trade-off study on physical `SM-A566B`, complete Scenario 3 manual VPN testing, and bring iOS `AegisPlatformPlugin.swift` up to honest capability parity.

---

## 6. Test Coverage Gaps

- **Missing Unit/Integration Suites**: No tests for Scam Conversation Intelligence, QR parser / EMVCo payment QR safety, Android Accessibility/Overlay App Risk Profiler, Threat Campaign Correlation, Biometric App Lock, encrypted local persistence recovery across restarts, or Adaptive Risk threshold bounds.
- **Partial Physical Hardware Gaps (`SM-A566B`)**: Interactive OS VPN consent & live DNS browse test (Scenario 3), real human speech Whisper INT8 device latency/RSS benchmark (`AX-708` — missing real 5s WAV fixtures), live thermal/battery profiling (`AX-1006`/`AX-1107`), and `FLAG_SECURE`-free golden/debug UI screenshot verification.
- **Unexecuted Local Static Gates**: `ruff` and `mypy` from `.github/workflows/ci.yml` not yet installed/executed locally; iOS Swift `RunnerTests` untested on Windows.
