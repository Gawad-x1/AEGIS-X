# AEGIS-X — Phase 2 Comprehensive Testing & Integration Audit Report

**Audit Date:** 2026-12-03  
**Phase Scope:** Phase 2 — Event-Driven Core Architecture (`ADV-P02`)  
**Repository Root:** `C:\Users\Ahmad\OneDrive\المستندات\AEGIS-X`

---

## 1. Executive Summary

The Phase 2 Event-Driven Core Architecture (`ADV-P02`) was audited end-to-end across Flutter/Dart, Android Kotlin native bridges, and Python (`ai_engine` + FastAPI `backend`). During the integration audit, two genuine integration gaps and two behavioral/security edge defects were discovered, fixed with minimal surgical patches, and verified across the complete Flutter and Python suites:

- **Overall Phase 2 Core Status:** **PASS** (Ready for Phase 3 `ADV-P03` for all Dart/Python event-driven core logic; **PARTIAL / NOT TESTED** for uncompiled Phase 2 APK reinstall & interactive physical-device flows on Samsung `SM-A566B` and Android Gradle JVM unit tests where `JAVA_HOME` is unset in the shell).
- **Flutter Static Analysis:** **PASS** (`0` issues).
- **Flutter Test Suite:** **PASS** (`28` passed, `0` failed).
- **Python Test Suite:** **PASS** (`113` passed, `0` failed, `5` upstream deprecation/PyTorch ONNX export warnings).
- **Git & Secret Hygiene:** **PASS** (`git diff --check` clean; `key.properties`, `aegis-release.jks`, and `models/*.onnx` confirmed ignored via `.gitignore` and absent from `git ls-files`).

---

## 2. Tests Executed & Exact Commands

| Suite / Check | Exact Command | Exit Code | Outcome | Status |
|---|---|---|---|---|
| Flutter Analyzer | `C:\dev\flutter\bin\flutter.bat analyze --no-pub --suppress-analytics` | `0` | `No issues found! (ran in 9.1s)` | **PASS** |
| Flutter Full Suite | `C:\dev\flutter\bin\flutter.bat test --no-pub --suppress-analytics -r expanded` | `0` | `+28: All tests passed!` | **PASS** |
| Python Full Suite | `C:\Python314\python.exe -m pytest -v --tb=short` | `0` | `113 passed, 5 warnings in 60.19s` | **PASS** |
| Git Whitespace Check | `git diff --check` | `0` | `0` whitespace/conflict errors (CRLF notices only) | **PASS** |
| Git Tracked Secrets Scan | `git ls-files \| Where-Object { $_ -match '...' }` + `git check-ignore -v` | `0` | `0` sensitive/model files tracked; `key.properties`, `.jks`, `.onnx` ignored | **PASS** |
| ADB Device Check | `$adb devices -l` (`%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe`) | `0` | `RKCY5005A2T device product:a56xnaxx model:SM_A566B device:a56x` connected (`pm path` present) | **PARTIAL** (connectivity verified; interactive Phase 2 APK UI/VPN tests not executed) |
| Android Gradle Unit Tests | `.\gradlew.bat testDebugUnitTest --offline` | `1` | `ERROR: JAVA_HOME is not set and no 'java' command could be found in your PATH.` | **NOT TESTED** |

> [!NOTE]
> `docs/MASTER_PROMPT.md` does not exist in this repository (`Test-Path` returned `False`); audit baselines used `docs/AEGIS_X_EVENT_DRIVEN_ARCHITECTURE.md` and `docs/TASK_TRACKER.md`.

---

## 3. Flutter Analyze Result

- **Command:** `C:\dev\flutter\bin\flutter.bat analyze --no-pub --suppress-analytics`
- **Status:** **PASS**
- **Result:** `No issues found! (ran in 9.1s)` after all Phase 2 bug fixes and test additions.

---

## 4. Flutter Test Result

- **Command:** `C:\dev\flutter\bin\flutter.bat test --no-pub --suppress-analytics -r expanded`
- **Status:** **PASS** (`28` passed, `0` failed, `0` skipped)

| Test File | Verified Scope | Result |
|---|---|---|
| `test/core/event_driven_core_test.dart` | `AegisEventBus`, `SlidingWindowStore`, 24-permutation + 2! + 6! invariance, `UNKNOWN` URL calibration matrix, `AegisAlertManager`, peer-signal preservation, all Flutter producers, secret-pattern & non-UTC guards | **10 passed** (`PASS`) |
| `test/application/aegis_app_state_test.dart` | Pure-Dart app state, localization RTL/LTR, consent gates, fusion, logging, deletion (`DART_APP_STATE_OK`) | **PASS** |
| `test/application/fusion_and_url_paths_test.dart` | AASIST `UNAVAILABLE` fusion, backend unreachable fallback, backend verify fusion, URL scan fusion | **4 passed** (`PASS`) |
| `test/contracts/event_contract_test.dart` | `v1.0.0` schema fixture parity (`events_parity_v1.json`) & privacy/model invariants (`DART_CONTRACT_PARITY_OK`) | **PASS** |
| `test/data/url_classifier_test.dart` | Packaged `url_classifier_weights.json` & `inspectUrlLocally` fusion integration | **2 passed** (`PASS`) |
| `test/data/url_protection_pipeline_test.dart` | URL normalization, shared-text extraction, SSRF guard, redirect resolver, classification tiers | **3 passed** (`PASS`) |
| `test/integration/url_protection_e2e_test.dart` | Link interception `CONFIRM` flow (`Go Back` blocks vs `Continue Anyway` opens), EN/AR RTL, VPN disclosure UI | **2 passed** (`PASS`) |
| `test/l10n/arabic_localization_test.dart` | Runtime EN/AR re-rendering without re-scanning & cloud reason-code localization fallback | **2 passed** (`PASS`) |
| `test/widget_test.dart` | Onboarding, dashboard, SSRF UI block, live `/health` status card, audio capture -> ONNX -> fusion UI flow | **3 passed** (`PASS`) |

*(Note: `aegis_app_state_test.dart` and `event_contract_test.dart` are script-style test entrypoints verified via `Shell:` completion lines inside the 28-case Flutter test run.)*

---

## 5. Python Pytest Result

- **Command:** `C:\Python314\python.exe -m pytest -v --tb=short`
- **Status:** **PASS** (`113 passed, 5 warnings in 60.19s`, `0` failed, `0` skipped)

Key Phase 2 & Fusion modules observed in the `113` passing items:
- `tests/unit/test_event_driven_core.py`: `6 passed` (`AegisEventBus` validation/dedupe/isolation, `UNKNOWN` URL calibration `0.30`/`0.59`/`CRITICAL`, `AlertManager.process_event`, peer-signal preservation, FastAPI `ServiceContainer.event_bus` API wiring, secret-pattern filtering).
- `tests/permutation/test_fusion_permutations.py`: `3 passed` (including 24-permutation invariance).
- `tests/unit/test_fusion_calibration_explain_alerts.py`: `4 passed`.
- `tests/unit/test_ingestion_and_normalization.py`: `9 passed`.
- `tests/unit/test_window_and_dedup.py`: `3 passed`.
- `tests/unit/test_contracts_and_schemas.py`: `4 passed`.
- `tests/integration/test_backend_api_and_fusion.py`: `3 passed`.
- `tests/integration/test_cross_modal_e2e_scenarios.py`: `1 passed`.
- `tests/security/test_backend_auth_rate_limit_privacy.py` & `test_privacy_invariants.py` & `test_security_audit_suite.py`: `17 passed`.

---

## 6. Event Producer Integration Matrix

| Producer / Signal Source | Layer | Connected to EventBus? | Modality / EventType | Verification Evidence & Notes | Status |
|---|---|---|---|---|---|
| `AegisAppState.runVoiceCheck` | Dart | **Yes** (`_publishSecurityEvent`) | `AUDIO` (`AUDIO_ANTI_SPOOF`, `CHALLENGE_LIVENESS`, `SPEAKER_VERIFICATION`) | Publishes 3 canonical events with monotonic IDs, UTC clock, subscriber isolation | **PASS** |
| `AegisAppState._ingestBackendVoiceReportAndFuse` | Dart | **Yes** (`_publishSecurityEvent`) | `AUDIO` (`AUDIO_ANTI_SPOOF`, `SPEAKER_VERIFICATION`, `CHALLENGE_LIVENESS`) | Verified via `fusion_and_url_paths_test.dart` & code inspection | **PASS** |
| `AegisAppState.inspectUrlLocally` (Manual URL) | Dart | **Yes** (`_finalizeUrlInspection` -> `_publishSecurityEvent`) | `URL` (`URL_INSPECTION`) | Verified across `event_driven_core_test.dart`, `url_classifier_test.dart`, `widget_test.dart` | **PASS** |
| `AegisAppState.handleIncomingUrlIntent` (`ACTION_SEND` / `ACTION_VIEW`) | Dart + Android | **Yes** (calls `inspectUrlLocally`) | `URL` (`URL_INSPECTION`) | Android intent flag `aegis_intent_consumed` + Flutter `confirmPendingUrlAction` non-duplicating | **PASS** (Dart); **NOT TESTED** (live OS intent dispatch on Phase 2 APK) |
| `AegisAppState.handleVpnNativeEvent` (`LOCAL_VPN_DNS`, `LOCAL_VPN_SNI`, `LOCAL_VPN_IP`) | Dart + Android | **Yes** (`domain_event` calls `inspectUrlLocally(..., domainOnly: true)`) | `URL` (`URL_INSPECTION`) | Verified in `event_driven_core_test.dart`; `status` events update `vpnStatus` without emitting false security events | **PASS** (Dart); **NOT TESTED** (live `VpnService` on Phase 2 APK) |
| `AegisAppState.performBiometricStepUp` | Dart + Android | **Yes (Fixed in Audit)** | `USER` (`USER_STEP_UP`) | Previously bypassed `eventBus`; patched and verified in `event_driven_core_test.dart` | **PASS** |
| Backend `POST /v1/events`, `/v1/voice/verify`, `/v1/url/inspect` | Python FastAPI | **Yes (Fixed in Audit)** | `AUDIO`, `URL`, `USER`, etc. | Previously bypassed `AegisEventBus`; wired `ServiceContainer.event_bus` via `ingest_via_event_bus` and verified in `test_event_driven_core.py` | **PASS** |
| `AegisAppState.refreshDiagnostics` (`PlatformCapabilityMatrix` / `FLAG_SECURE`) | Dart + Android | **No (Intentional Snapshot)** | `PLATFORM` (`PLATFORM_SECURITY`) | Intentionally does not inject synthetic boot events into empty timeline (`events=0` invariant) | **PARTIAL** (Design choice documented) |
| `AegisAppState.confirmPendingUrlAction` | Dart | **No (UI Record Only)** | UI (`UrlProtectionEvent`) | Intentionally logs UI action without re-publishing `URL_INSPECTION` to prevent double counting | **PASS** |
| `AudioQuality` standalone event | Dart / Python | **Partial** | `AUDIO_QUALITY` | Embedded inside every audio event's `quality_status`; standalone `AUDIO_QUALITY` event deferred to Phase 3 (`ADV-P03`) | **PARTIAL** |
| Overlay / Accessibility Profiler | Android / Dart | **No (Not Implemented)** | `PLATFORM` (`PLATFORM_SECURITY`) | Deferred to Phase 5 (`ADV-P05`); synthetic `PLATFORM_SECURITY` 6-permutation fusion parity verified | **NOT TESTED** (Real native detector out of Phase 2 scope) |

---

## 7. Results for All 24 Permutations & Sliding Window Behavior

- **4! (24) Permutations (Dart `LocalRiskFusionRepository`):** Tested all `24` orderings of `SPEAKER_VERIFICATION` (`NON_MATCH`, `0.85`), `AUDIO_ANTI_SPOOF` (`SPOOF_SUSPECTED`, `0.88`), `CHALLENGE_LIVENESS` (`FAILED`, `0.80`), and `URL_INSPECTION` (`SUSPICIOUS`, `0.72`) in `test/core/event_driven_core_test.dart`. Every permutation produced identical `RiskLevel.critical`, identical `aggregatedRiskScore`, `RecommendedAction.requireStepUpAuth`, and identical deterministic `decisionId` (`dec-...`). **Status: PASS**
- **4! (24) Permutations (Python `BaselineFusionEngine`):** Verified in `tests/permutation/test_fusion_permutations.py` (`3 passed`, `agreement=1.0`, `max_score_delta=0.0`). **Status: PASS**
- **Cross-Modal Pairwise & Tri-Modal Permutations (`Audio <-> URL` 2! and `Overlay/PlatformSecurity <-> Audio <-> URL` 6!):** Verified identical `decisionId`, `aggregatedRiskScore`, and `RiskLevel.critical` across all orderings in `test/core/event_driven_core_test.dart`. **Status: PASS**
- **Edge Cases Verified:**
  - Missing modalities (`MISSING_MODALITY:...` in Python & single-modality URL/Audio evaluation in Dart) -> **PASS**
  - Late-arrival grace (`<= 60s` accepted as `acceptedLate` with `LATE_ARRIVING_EVENTS`) & beyond `300s + 60s` rejected (`rejectedExpiredLate`) -> **PASS**
  - Future timestamp rejection (`> 30s` `rejectedFutureSkew`) & `CLOCK_SKEW_EVENTS` uncertainty -> **PASS**
  - Duplicate `event_id` (`DUPLICATE_EVENT_ID`) & duplicate semantic evidence fingerprint with different `event_id` (`DUPLICATE_EVIDENCE`) -> **PASS**
  - Sliding-window expiration via `ManualAegisClock` & `maxEventsPerBucket` eviction -> **PASS**
  - Repeated events from same `(sourceModule, eventType)` collapsed cleanly without double counting -> **PASS**

---

## 8. UNKNOWN URL Calibration Results

| Test Case | Input / Setup | Calibrated Output | Raw Logit Preserved | Verdict / Alert | Status |
|---|---|---|---|---|---|
| Offline benign unknown (`htmhell.dev`) | `https://www.htmhell.dev/adventcalendar/2026/21/` with `url_classifier_weights.json`, `indicators=[]` | `EventStatus.unknown`, `confidence=null`, `riskScore < 0.35` (`<= 0.30` cap) | `reasonParams['rawProbability']` & `attributes['raw_probability']` | `RiskLevel.low`, `activeAlerts` empty | **PASS** |
| Missing reputation (empty `LocalDomainIntelligence`) | Same unknown URL with zero allowlist/blocklist entries | `EventStatus.unknown`, `riskScore <= 0.30` | Yes | `RiskLevel.low` | **PASS** |
| Direct fusion cap w/o indicators | Synthetic `EventStatus.unknown`, `riskScore=0.668879`, `indicator_count=0` | Capped at `0.30` (Dart & Python) | Yes (`UNKNOWN_URL_RISK_CAPPED:...` note) | `RiskLevel.low` | **PASS** |
| Indicator-bearing `UNKNOWN` URL (VPN domain-only) | `www.htmhell.dev` (`domainOnly: true`, `DOMAIN_ONLY_INSPECTION`) & direct `indicator_count=2` (`0.670`/`0.674`) | `[0.35, 0.59]` (direct capped at `0.59`) | Yes (`UNKNOWN_URL_RISK_CAPPED:...` note) | `RiskLevel.medium` (never `HIGH`) | **PASS** |
| Known benign allowlisted | `https://google.com/` with allowlisted `google.com` | `EventStatus.benign` | Yes | `RiskLevel.low` | **PASS** |
| Malformed / unsafe scheme | `javascript:alert(1)` | `EventStatus.blocked` | N/A (`1.0`) | `RecommendedAction.blockLinkUntilConfirmed` | **PASS** |
| Verified malicious URLs | `http://allegrolokalnie.oferta-specjalna8734.cfd/item`, `https://aegis-phish-test.invalid/login` | `EventStatus.malicious`, unmasked `>= 0.90` | Yes | `RiskLevel.critical`, immediate `CRITICAL` alert | **PASS** |

*Caveat:* Calibration boundary tests confirm deterministic policy behavior on packaged `url_classifier_weights.json`, curated `PhishTank`/benign test fixtures, and synthetic raw-score boundary cases; they do not substitute for full external dataset calibration metrics (`AX-1104`).

---

## 9. AlertManager Verification Results

- **Immediate Single-Event Alerts:** `processEvent` / `process_event` triggers `NEW` `MEDIUM`/`HIGH`/`CRITICAL` alerts immediately without waiting for multimodal fusion (**PASS**).
- **Grouped Active Alerts & Severity Mapping:** `groupedActiveAlerts()` and `AlertSeverity` (`INFORMATIONAL`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) verified across Dart and Python (**PASS**).
- **Cooldown & Duplicate Suppression:** Repeated equal/lower-severity evaluations inside `120s` cooldown transition to `COOLDOWN_SUPPRESSED` with `suppressedCount` incremented (**PASS**).
- **Dismissal & Escalation Override:** `dismiss` suppresses repeat equal-severity notifications within cooldown, while a severity escalation (e.g., `MEDIUM`/`HIGH` -> `CRITICAL`) breaks both cooldown and dismissal immediately as `ESCALATED` (**PASS**).
- **Peer Lower-Severity Signal Preservation (Fixed):** `CHALLENGE_LIVENESS: UNAVAILABLE` or `SPEAKER_VERIFICATION: MATCH` sharing `correlationId` with a `CRITICAL` `SPOOF_SUSPECTED` alert no longer expires the active critical alert (**PASS**).
- **Subscriber Error Isolation Recovery:** Throwing subscribers on Dart & Python `AegisEventBus` are caught per-subscriber, counted in `subscriberErrorCount` / `subscriber_failures`, and never block `AlertManager` or `SlidingWindowStore` (**PASS**).

---

## 10. Security & Code Hygiene Findings

- **Payload Validation & Privacy:** Both Dart `SecurityEvent` (`security_event.dart`) and Python `SecurityEvent` (`schemas.py`) enforce UTC timestamps, `maxLength` bounds (`event_id<=128`, `source_module<=64`, `model_version<=128`, `evidence_reference<=256`), prohibited raw biometric/secret attribute keys, `MODEL_UNAVAILABLE`/`UNAVAILABLE` no-score invariants, and `SecurityEvent.safeEvidenceRef` truncation (`<= 256`) -> **PASS**.
- **Secret-Pattern Filtering Strengthened:** During audit, expanded `evidenceReference` / string-value regex filters in both Dart and Python to reject `api_key=...`, `secret=...`, `password=...`, `access_token=...`, `refresh_token=...`, and `Bearer <token>` alongside existing `otp`/`passcode`/`pin`, `data:audio/`, and PEM private keys -> **PASS**.
- **Deduplication Boundedness & FNV-1a Scope:** Dart `AegisEventBus` (`maxDedupeEntries=2000`), `SlidingWindowStore` (`maxEventsPerBucket=500`, `maxDedupeEntries=2000`), `AegisAlertManager` (`maxAlerts=100`), and Python `EventDeduplicator` (`max_entries=10000`) enforce bounded eviction. Confirmed by code inspection that Dart's 64-bit FNV-1a hash in `AegisEventBus.computeEvidenceFingerprint` is used **strictly** as a non-cryptographic in-memory deduplication key (never for cryptographic integrity or tamper detection), whereas Python uses SHA-256 for fingerprints and `AndroidKeyStore` AES-GCM / Python AES-GCM vaults protect templates -> **PASS**.
- **Single-Sink Logging:** `MethodChannelNativeBridge.logDiagnostic` (`main.dart`) falls back to `debugPrint` only when the native channel fails, preventing duplicate Android `logcat` emission (`NOT TESTED` live on `SM-A566B` after Phase 2 edit) -> **PARTIAL**.
- **Tracked Sensitive Files (`git ls-files`):** `0` `.env`, `key.properties`, `.jks`, `.keystore`, `.p12`, `.pem`, `.pfx`, `.sqlite`, `.db`, or `.onnx` files tracked in Git; `.gitignore` actively excludes `mobile/aegis_flutter/android/key.properties`, `aegis-release.jks`, and `models/` -> **PASS**.

---

## 11. Bugs Found & Fixes Applied During This Audit

1. **Peer Signal Premature Alert Expiration (Dart & Python) — HIGH:**
   - **Cause:** `AegisAlertManager` (`aegis_alert_manager.dart`) and `AlertManager` (`ai_engine/fusion/alerts.py`) expired any active alert for a `correlationId` whenever a peer signal (such as `CHALLENGE_LIVENESS = UNAVAILABLE` or `SPEAKER_VERIFICATION = MATCH`) arrived with severity `< MEDIUM` on the same `correlationId`. Additionally, immediate `processDecision` right after `processEvent` in `AegisAppState` transitioned a single scan's `NEW` alert to `COOLDOWN_SUPPRESSED`.
   - **Fix:** Preserved active alerts when peer signals from a different `(eventType, sourceModule)` report lower severity (`isFusionDecision` / `source_tag`), reserving expiration for matching producer recovery or full-window `FusionDecision` resolution; correlated same-scan `processEvent` -> `processDecision` handoffs without false cooldown suppression. Verified via new peer-signal preservation tests in both Dart and Python.
2. **Disconnected Existing Event Producers — MEDIUM:**
   - **Cause:** `AegisAppState.performBiometricStepUp()` updated `lastStepUpResponse` without publishing `EventType.userStepUp` to `eventBus`; Python `ServiceContainer` (`backend/app/services/container.py`) and `router.py` called `fusion_engine.ingest()` directly without dispatching through `ai_engine.fusion.event_bus.AegisEventBus`.
   - **Fix:** Connected `performBiometricStepUp()` to `eventBus` (`EventType.userStepUp`) and wired `ServiceContainer.event_bus` (`ingest_via_event_bus`) into `/v1/events`, `/v1/voice/verify`, and `/v1/url/inspect`. Verified end-to-end in `event_driven_core_test.dart` and `test_event_driven_core.py`.
3. **Secret-Pattern Regex Gap in `evidenceReference` — LOW/MEDIUM:**
   - **Cause:** `evidence_reference` regex checked `otp`/`pin`/`passcode`, `data:audio/`, and PEM keys, while `api_key=`, `password=`, `secret=`, `access_token=`, `refresh_token=`, and `Bearer` JWT strings were only blocked as `attributes` keys.
   - **Fix:** Added matching regex guards to both `security_event.dart` and `ai_engine/fusion/schemas.py`, verified by Dart & Python unit tests.

---

## 12. Remaining Blocked / Physical-Device Tests (`SM-A566B`)

Although `SM-A566B` (`RKCY5005A2T`) was detected over USB (`adb devices -l`), **no interactive Phase 2 APK build, install, or manual phone UI tests were executed** during this audit:

### Samsung `SM-A566B` Physical-Device QA Checklist (Phase 2 Build Pending Execution)
- [ ] **Android Gradle JVM Unit Tests:** Set `JAVA_HOME` (JDK 17+) and run `.\gradlew.bat testDebugUnitTest --offline` (`UrlProtectionUnitTest.kt`). *(Currently `NOT TESTED`)*
- [ ] **Build & Install Phase 2 APK:** Build updated `app-arm64-v8a-release.apk`, install on `RKCY5005A2T`, verify cold launch & `HAS_16KB_COMPAT_DIALOG == False`. *(Currently `NOT TESTED`)*
- [ ] **Single-Sink Logcat Verification:** Verify `adb -s RKCY5005A2T logcat` emits single `AEGIS_URL` / `AEGIS_FUSION` native log lines without duplicate `I flutter` console echoes during URL/voice checks. *(Currently `NOT TESTED`)*
- [ ] **Live `ACTION_SEND` / `ACTION_VIEW` & `UNKNOWN` URL Calibration UI:** Share `https://www.htmhell.dev/adventcalendar/2026/21/` via Android Share Sheet to AEGIS-X and confirm `UrlConfirmationScreen` + `ThreatTimelineScreen` render calibrated `LOW` (`UNKNOWN` badge, raw probability preserved, no `HIGH` inflation). *(Currently `NOT TESTED`)*
- [ ] **Interactive `VpnService` + Live DNS/SNI Domain Event:** Approve Android OS VPN consent dialog manually, trigger DNS/SNI lookup (including controlled test domain), verify `android_vpn_domain_inspector` events flow into `AegisEventBus` and update active alerts. *(Currently `NOT TESTED`)*
- [ ] **Hardware `BiometricPrompt` Step-Up -> `USER_STEP_UP` Event:** Trigger **Complete OS Biometric Step-Up** on physical fingerprint/face sensor and confirm `USER_STEP_UP` (`PASSED`) appears in `ThreatTimelineScreen`. *(Currently `NOT TESTED`)*

---

## 13. Remaining Risks & Limitations

1. **Per-Scan Correlation IDs in `AegisAppState`:** `runVoiceCheck` (`local-voice-<ms>`) and `inspectUrlLocally` (`local-url-<ms>`) use distinct per-operation `correlationId` buckets when invoking `fusionRepository.evaluateWindow(correlationId: corr)`. Single-modality and same-session tests behave deterministically, while automatic cross-app cross-modal UI correlation (combining a standalone voice check bucket with a separate manual URL scan bucket unless sharing a session `correlationId` or evaluating the global `null` window) remains an explicit Phase 6/8 design decision.
2. **High-Frequency VPN DNS Queries:** `AegisVpnService` `domain_event`s arrive rapidly; `protectionEvents` deduplicates within `2s`, whereas `inspectUrlLocally` stamps millisecond-precision `correlationId`s (`local-url-<ms>`), so repeated lookups `> 1ms` apart generate distinct correlation buckets on `AegisEventBus`.
3. **Android JDK Missing in Shell & Unexecuted Physical Tests:** Gradle unit tests could not run (`JAVA_HOME` unset), and Samsung `SM-A566B` physical behavior (`logcat`, `BiometricPrompt`, `VpnService`) awaits rebuilt APK installation.
4. **Future Phase Producers:** Overlay/Accessibility profiler (`Phase 5`), Financial Fraud / Campaign Correlation (`Phase 6`), QR/Scam NLP (`Phase 7`), and real VoxCeleb1/ASVspoof2019 corpora benchmarks (`Phase 10`) remain outside Phase 2 scope.

---

## 14. Final Readiness Decision

- **Verdict:** **PASS — Phase 2 (`ADV-P02`) is verified and READY for Phase 3 (`ADV-P03`).**
- **Basis:** Zero analyzer issues (`No issues found!`), `28/28` Flutter tests passing (including 24-permutation, 6-permutation, `SlidingWindowStore`, `AegisEventBus`, `AegisAlertManager`, `UNKNOWN` URL calibration, and all connected Dart producers), `113/113` Python tests passing (including FastAPI `ServiceContainer.event_bus` and `test_event_driven_core.py`), clean Git secret/diff hygiene, and clear documentation of remaining physical-device and Phase 5+ items.
