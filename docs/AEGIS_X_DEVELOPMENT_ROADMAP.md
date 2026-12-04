# AEGIS-X — 12-Phase Evolution & Enhancement Roadmap

Execution rule: **Work strictly one phase at a time.** Each phase defines exact file scopes, mandatory automated/device validation, tracker updates, and unresolved limitations before advancing.

---

### Phase 1: Full Architecture & Security Audit *(Current Phase — Audit Complete)*
- **Objectives**: Inspect entire repo (Python, Flutter/Dart, Android Kotlin, iOS Swift, CI/dependencies, Git/secrets, large binaries) and deliver canonical audit & planning baselines.
- **Deliverables**: `AEGIS_X_ADVANCED_DEVELOPMENT_AUDIT.md`, `AEGIS_X_EVENT_DRIVEN_ARCHITECTURE.md`, `AEGIS_X_PLATFORM_CAPABILITY_MATRIX.md`, `AEGIS_X_SECURITY_HARDENING.md`, `AEGIS_X_RESEARCH_EVALUATION_PLAN.md`, `AEGIS_X_DEVELOPMENT_ROADMAP.md`, `TASK_TRACKER.md`.
- **Exit Gate**: User review & approval of Phase 1 Audit before modifying application source code.

### Phase 2: Event-Driven Core Architecture
- **Objectives**: Introduce unified async `AegisEventBus` in Dart, decouple immediate per-modality warning triggers from sliding-window correlation, fix `UNKNOWN` URL score inflation in `LocalRiskFusionRepository`, add severity tiers (`Informational`..`Critical`), port bounded `SlidingWindowStore` (`300s` + `60s` grace) + `AlertManager` cooldown parity to Dart, and eliminate duplicate `logDiagnostic` emissions.
- **Files**: `contracts/schemas/`, `ai_engine/fusion/`, `mobile/aegis_flutter/lib/domain/`, `lib/data/repositories/local_risk_fusion_repository.dart`, `lib/application/`.
- **Validation**: Dart & Python unit + 24-permutation parity tests + `flutter analyze`.

### Phase 3: Audio & Voice Protection Improvements
- **Objectives**: Add Egyptian Arabic lexicon & phonetic normalization to `ChallengeGenerator` + `liveness/matcher.py`, enhance audio quality noise/clipping/duration uncertainty reporting, separate identity vs anti-spoofing metrics cleanly in UI/API, add noise-robustness/codec-degradation evaluation hooks, and keep `VoxCeleb1`/`ASVspoof`/`AX-708` benchmarks strictly gated on real corpora.
- **Files**: `ai_engine/audio/liveness/`, `ai_engine/audio/preprocessing/`, `mobile/aegis_flutter/lib/features/`, `research/evaluation/`.
- **Validation**: `pytest` audio & liveness suites + Dart localization tests.

### Phase 4: URL Intelligence, Brand Typosquatting & Hybrid Architecture *(ADV-P04 + Official Hybrid URL Intelligence Complete)*
- **Objectives**: Port deterministic brand typosquatting (`_detect_brand_typosquat` parity covering all 6 mechanisms + RFC 3492 Punycode), enforce the official **Hybrid URL Intelligence Architecture** across Python backend and Flutter client (Local Instant Inspection + non-blocking Online Deep Inspection + deterministic `HybridUrlRiskDecisionEngine`), enforce the 4 canonical states (`SAFE`, `SUSPICIOUS`, `MALICIOUS`, `UNKNOWN`) with `UNKNOWN != SAFE`, TTL response caching, explicit provider/online states (`not_checked`/`inconclusive`/`unavailable`/`checked`), and EN/AR RTL UX badges.
- **Delivered Files**: `ai_engine/contracts.py`, `ai_engine/url/decision.py`, `features.py`, `classifier.py`, `resolver.py`, `inspector.py`, `backend/app/api/v1/router.py`, `backend/app/services/container.py`, `contracts/openapi/aegis_x_api.yaml`, `contracts/schemas/security_event.schema.json`, `contracts/fixtures/url_parity_fixtures.json`, `contracts/fixtures/url_hybrid_decision_fixtures.json`, `mobile/aegis_flutter/lib/data/url_brand_typosquat.dart`, `url_hybrid_decision.dart`, `url_normalizer.dart`, `url_classifier.dart`, `backend_api_client.dart`, `aegis_app_state.dart`, `app_localizations.dart`, `aegis_screens.dart`, `tests/unit/test_url_brand_typosquat_parity.py`, `tests/unit/test_hybrid_url_intelligence.py`, `mobile/aegis_flutter/test/data/url_brand_typosquat_parity_test.dart`, `mobile/aegis_flutter/test/data/hybrid_url_intelligence_test.dart`.
- **Validation**: Shared 29-case typosquatting parity fixtures + 16-case hybrid fusion fixtures across `pytest` & `flutter test` + SSRF/loop/timeout/conflict/EN-AR widget verification; external URLhaus/OpenPhish network feeds use injectable mock HTTP transports in offline CI.

### Phase 5: Overlay & Accessibility Threat Detection (Android)
- **Objectives**: Implement contextual Android `AppRiskProfiler` in Kotlin (`AccessibilityManager.getEnabledAccessibilityServiceList`, `PackageManager` dangerous permission combos `SYSTEM_ALERT_WINDOW` + `BIND_ACCESSIBILITY_SERVICE` + `MEDIA_PROJECTION` + unknown installer source) surfacing structured App Risk Profiles (app name, package ID, permissions, contextual indicators, confidence, action) without falsely condemning legitimate accessibility apps. Disclose honest Android 11+ `<queries>` limits and iOS non-feasibility.
- **Files**: `android/app/src/main/kotlin/.../security/`, `AegisPlatformPlugin.kt`, `AndroidManifest.xml`, `lib/core/platform/`, `lib/features/`.
- **Validation**: Kotlin JUnit profiler tests + Flutter widget tests (EN/AR RTL) + `SM-A566B` live audit.

### Phase 6: Cross-Modal Fusion, Financial Fraud Engine & Adaptive Risk
- **Objectives**: Implement dedicated `FinancialFraudRiskEngine` (preventing double-counting correlated indicators), **Threat Campaign Correlation** (linking matching infra/domains/impersonation patterns cleanly), and bounded **Adaptive Risk Engine** (auditable reasons, strict safety floor, never retraining models from untrusted feedback).
- **Files**: `ai_engine/fusion/`, `mobile/aegis_flutter/lib/domain/`, `lib/data/repositories/`, `tests/permutation/`.
- **Validation**: Multi-order permutation suite (`Audio`/`URL`/`Overlay`/`Scam`/`QR`) + double-count prevention tests.

### Phase 7: QR Code Security & Scam Conversation Intelligence
- **Objectives**: Add local QR payload & EMVCo payment-QR parser + camera/gallery QR scan integration -> `UrlConfirmationScreen` preview; implement contextual multi-signal **Scam Conversation Intelligence** supporting **English, Modern Standard Arabic, and Egyptian Arabic** (urgency + impersonation + OTP/remote-control/transfer coercion without keyword-only false positives).
- **Files**: `ai_engine/nlp/` or `ai_engine/scam/`, `ai_engine/qr/`, `mobile/aegis_flutter/lib/data/`, `lib/features/`, `app_localizations.dart`.
- **Validation**: Bilingual & Egyptian Arabic contextual scam tests + malicious/payment QR tests.

### Phase 8: Unified Security Dashboard & Chronological Threat Timeline
- **Objectives**: Upgrade `SecurityDashboardScreen` and `ThreatTimelineScreen` with active threat summary cards (Audio, URL/VPN, QR, Overlay, Scam), correlated campaign badges, user dismiss/confirm audit markers, severity filtering, and responsive EN LTR / AR RTL layouts.
- **Files**: `mobile/aegis_flutter/lib/features/`, `lib/core/l10n/`.
- **Validation**: Widget integration tests across EN/AR RTL + accessibility semantics checks.

### Phase 9: Privacy Hardening & Encrypted Offline-First Protection
- **Objectives**: Replace in-memory event map with encrypted hash-chained local persistence (hardware-backed AES key via `AndroidKeyStore`/Keychain), add optional **Biometric App Lock**, offline-to-cloud queued sync with explicit `LOCAL_VERIFIED` / `CACHED_INTEL` / `CLOUD_VERIFIED` / `UNKNOWN` provenance badges, and telemetry/log redaction audit.
- **Files**: `AegisPlatformPlugin.kt`, `AegisPlatformPlugin.swift`, `mobile/aegis_flutter/lib/data/`, `lib/application/`.
- **Validation**: Persistence across restart + hash-chain tamper detection + privacy invariant tests.

### Phase 10: Scientific Evaluation & ONNX Optimization Benchmarks
- **Objectives**: Evaluate `ecapa_tdnn` and `aasist` INT8/FP16 quantized candidates (`research/evaluation/onnx_reports/optimized_candidates/`), run `VoxCeleb1`/`ASVspoof` runners if datasets are supplied, run multi-modal campaign & permutation benchmarks, and enforce `ruff`/`mypy`/security audit checks cleanly.
- **Files**: `research/evaluation/`, `research/experiments/`, `reports/`.
- **Validation**: Reproducible JSON reports + updated `ieee_paper_draft.md`.

### Phase 11: Android Physical-Device QA (`SM-A566B`, Android 17)
- **Objectives**: Execute interactive Scenario 3 OS VPN consent + live DNS/blocklist browsing, overlay/accessibility real-app scan, QR & scam scenarios, offline resilience check, release R8 verification, and physical battery/thermal/memory profiling (`run_physical_android_qa.py`) on Samsung `SM-A566B`.
- **Files**: `scripts/`, `reports/`, `mobile/aegis_flutter/android/app/build.gradle.kts`.
- **Validation**: Signed release APK + device logs + physical device report (`is_physical_device=true`).

### Phase 12: iOS Capability Assessment & Supported Implementation
- **Objectives**: Bring `AegisPlatformPlugin.swift` to MethodChannel parity for all iOS-supported APIs (`AVAudioEngine` mic capture, preference persistence, external Safari launch), implement iOS Share Extension (`ACTION_SEND` equivalent) + capture warning (`UIScreen.isCaptured`), configure iOS ONNX Runtime pod spec cleanly, and document macOS Xcode build/sign verification steps.
- **Files**: `mobile/aegis_flutter/ios/Runner/`, `ios/AegisShareExtension/` (design/code), `docs/AEGIS_X_PLATFORM_CAPABILITY_MATRIX.md`.
- **Validation**: Host static checks + documented macOS Xcode `RunnerTests` / `NEPacketTunnelProvider` entitlement gate.
