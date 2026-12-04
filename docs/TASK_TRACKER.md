# AEGIS-X Task Tracker

Status definitions: `Backlog` | `Ready` | `In Progress` | `Blocked` | `Review` | `Done`

## Phase 0 — Architecture, repository, and engineering contracts

| Task ID | Task | Status | Primary Artifacts | Dependencies |
|---|---|---|---|---|
| AX-001 | Repository audit | Done | `docs/architecture/repository_audit.md` | None |
| AX-002 | System architecture | Done | `docs/architecture/system_architecture.md` | AX-001 |
| AX-003 | Threat model | Done | `docs/threat_model/threat_model.md` | AX-002 |
| AX-004 | Event contract | Done | `contracts/schemas/`, `ai_engine/fusion/schemas.py`, `mobile/aegis_flutter/lib/domain/models/` | AX-002 |
| AX-005 | API contracts | Done | `contracts/openapi/aegis_x_api.yaml`, `ai_engine/contracts.py`, `mobile/aegis_flutter/lib/domain/repositories/` | AX-004 |
| AX-006 | Development environment | Done | `docs/architecture/development_environment.md` | AX-001 |
| AX-007 | Quality gates | Done | `pyproject.toml`, `.github/workflows/ci.yml`, `.editorconfig` | AX-001 |
| AX-008 | Privacy baseline | Done | `docs/privacy/privacy_baseline.md` | AX-003 |

## Phase 1 — Core risk engine and event processing

| Task ID | Task | Status | Primary Artifacts | Dependencies |
|---|---|---|---|---|
| AX-101 | Event ingestion | Done | `ai_engine/fusion/ingestion.py` | AX-004 |
| AX-102 | Event normalization | Done | `ai_engine/fusion/normalizer.py` | AX-101 |
| AX-103 | Sliding time window | Done | `ai_engine/fusion/window.py` | AX-102 |
| AX-104 | Late event handling | Done | `ai_engine/fusion/window.py` | AX-103 |
| AX-105 | Deduplication | Done | `ai_engine/fusion/deduplicator.py` | AX-103 |
| AX-106 | Baseline fusion | Done | `ai_engine/fusion/engine.py` | AX-103, AX-105 |
| AX-107 | Threshold calibration interface | Done | `ai_engine/fusion/calibration.py` | AX-106 |
| AX-108 | Explanation engine | Done | `ai_engine/explainability/explainer.py` | AX-106 |
| AX-109 | Permutation tests | Done | `ai_engine/fusion/permutation_eval.py`, `tests/permutation/test_fusion_permutations.py` | AX-106 |
| AX-110 | Alert lifecycle | Done | `ai_engine/fusion/alerts.py` | AX-108 |

## Phase 2 — Audio ingestion and preprocessing

| Task ID | Task | Status | Primary Artifacts | Dependencies |
|---|---|---|---|---|
| AX-201 | Audio input contract | Done | `ai_engine/audio/preprocessing/contract.py` | AX-005 |
| AX-202 | Decoder adapter | Done | `ai_engine/audio/preprocessing/decoder.py` | AX-201 |
| AX-203 | Canonical preprocessing | Done | `ai_engine/audio/preprocessing/preprocessor.py` | AX-202 |
| AX-204 | Quality analysis | Done | `ai_engine/audio/preprocessing/quality.py` | AX-203 |
| AX-205 | Streaming/chunk policy | Done | `ai_engine/audio/preprocessing/streaming.py` | AX-201 |
| AX-206 | Preprocessing tests | Done | `tests/fixtures/audio/`, `tests/unit/test_audio_*.py` | AX-203, AX-204 |

## Phase 3 — Speaker identity verification (ECAPA-TDNN)

| Task ID | Task | Status | Primary Artifacts | Dependencies |
|---|---|---|---|---|
| AX-301 | Model provenance | Done | `docs/model_cards/ecapa_tdnn_speaker.md`, `ai_engine/audio/speaker_verification/provenance.py` | AX-201 |
| AX-302 | Enrollment workflow | Done | `ai_engine/audio/speaker_verification/enrollment.py` | AX-204 |
| AX-303 | Embedding extraction | Done | `ai_engine/audio/speaker_verification/ecapa_tdnn.py` | AX-301, AX-203 |
| AX-304 | Voice template creation | Done | `ai_engine/audio/speaker_verification/template.py` | AX-302, AX-303 |
| AX-305 | Similarity scoring | Done | `ai_engine/audio/speaker_verification/scoring.py` | AX-303, AX-304 |
| AX-306 | Threshold calibration | Done | `ai_engine/audio/speaker_verification/calibration.py` | AX-305 |
| AX-307 | Verification states | Done | `ai_engine/audio/speaker_verification/verifier.py` | AX-204, AX-305, AX-306 |
| AX-308 | Secure template storage | Done | `ai_engine/audio/speaker_verification/storage.py` | AX-304, AX-008 |
| AX-309 | Profile lifecycle | Done | `ai_engine/audio/speaker_verification/storage.py` | AX-308 |
| AX-310 | Speaker evaluation | Done | `ai_engine/audio/speaker_verification/evaluation.py`, `research/evaluation/speaker_eval.py` | AX-306 |

## Phase 4 — Audio deepfake / anti-spoofing (AASIST)

| Task ID | Task | Status | Primary Artifacts | Dependencies |
|---|---|---|---|---|
| AX-401 | Dataset audit | Done | `docs/research_methodology/antispoof_dataset_audit.md`, `research/datasets/manifest.py` | AX-003 |
| AX-402 | Anti-spoof preprocessing | Done | `ai_engine/audio/anti_spoofing/preprocessing.py` | AX-401, AX-203 |
| AX-403 | AASIST integration | Done | `ai_engine/audio/anti_spoofing/aasist.py`, `docs/model_cards/aasist_antispoof.md` | AX-402 |
| AX-404 | Training/evaluation pipeline | Done | `research/training/antispoof_train.py` | AX-403 |
| AX-405 | RawNet2 baseline | Done | `ai_engine/audio/anti_spoofing/rawnet2.py` | AX-402 |
| AX-406 | Spoof inference adapter | Done | `ai_engine/audio/anti_spoofing/detector.py` | AX-403 |
| AX-407 | Replay research adapter | Done | `ai_engine/audio/anti_spoofing/replay_adapter.py` | AX-401 |
| AX-408 | Cross-domain evaluation | Done | `ai_engine/audio/anti_spoofing/evaluation.py`, `research/evaluation/antispoof_eval.py` | AX-404, AX-405 |
| AX-409 | Anti-spoof metrics | Done | `ai_engine/audio/anti_spoofing/evaluation.py` | AX-404, AX-408 |
| AX-410 | Model optimization | Done | `research/evaluation/model_benchmark.py` | AX-406, AX-409 |

## Phase 5 — Challenge-response and voice decision fusion

| Task ID | Task | Status | Primary Artifacts | Dependencies |
|---|---|---|---|---|
| AX-501 | Challenge generator | Done | `ai_engine/audio/liveness/challenge.py` | AX-005 |
| AX-502 | Speech transcription adapter | Done | `ai_engine/audio/liveness/asr.py` | AX-201 |
| AX-503 | Challenge matcher | Done | `ai_engine/audio/liveness/matcher.py` | AX-501, AX-502 |
| AX-504 | Liveness result model | Done | `ai_engine/audio/liveness/service.py` | AX-503, AX-204 |
| AX-505 | Voice decision fusion | Done | `ai_engine/audio/liveness/voice_decision.py` | AX-307, AX-406, AX-504 |
| AX-506 | Step-up authentication | Review | `ai_engine/audio/liveness/step_up.py` (policy & Python interface done; OS biometric bridge in `AX-809`) | AX-505, AX-806 |
| AX-507 | Voice explanation report | Done | `ai_engine/audio/liveness/report.py` | AX-505, AX-108 |

## Phase 6 — URL intelligence and safe inspection

| Task ID | Task | Status | Primary Artifacts | Dependencies |
|---|---|---|---|---|
| AX-601 | URL parser/canonicalizer | Done | `ai_engine/url/parser.py` | AX-005 |
| AX-602 | Lexical/domain features | Done | `ai_engine/url/features.py` | AX-601 |
| AX-603 | Short-link resolver | Done | `ai_engine/url/resolver.py` | AX-601 |
| AX-604 | SSRF guard | Done | `ai_engine/url/ssrf.py` | AX-603 |
| AX-605 | Threat-intelligence adapters | Done | `ai_engine/url/threat_intel.py` (`UrlHausFeedAdapter` w/ `Auth-Key`, `OpenPhishFeedAdapter` verified against live feed) | AX-001 |
| AX-606 | URL classifier | Done | `ai_engine/url/classifier.py`, `research/evaluation/url_eval.py`, `url_live_eval.py` (OpenPhish+Tranco domain-disjoint baseline+logistic eval; `is_placeholder=True` preserved pending URLhaus `Auth-Key` + benign path corpus) | AX-602, AX-605 |
| AX-607 | Sandbox interface | Done | `ai_engine/url/sandbox.py`, `docker/sandbox_policy.md` | AX-604 |
| AX-608 | URL risk output | Done | `ai_engine/url/inspector.py` | AX-606, AX-607 |
| AX-609 | URL UI integration | Done | `ai_engine/url/ui_policy.py`, `UrlScannerScreen` & `BackendApiClient.inspectUrl` wired | AX-608, AX-1002 |

## Phase 9 — Backend and service integration

| Task ID | Task | Status | Primary Artifacts | Dependencies |
|---|---|---|---|---|
| AX-901 | FastAPI foundation | Done | `backend/app/main.py`, `backend/app/core/config.py` | AX-005 |
| AX-902 | Authentication/authorization | Done | `backend/app/security/auth.py`, `backend/app/security/rate_limit.py`, `backend/app/security/redaction.py` | AX-901 |
| AX-903 | Audio inference API | Done | `backend/app/api/v1/router.py` (`POST /v1/voice/verify`) | AX-505, AX-902 |
| AX-904 | URL inspection API | Done | `backend/app/api/v1/router.py` (`POST /v1/url/inspect`) | AX-608, AX-902 |
| AX-905 | Event API | Done | `backend/app/api/v1/router.py` (`POST /v1/events`) | AX-004, AX-902 |
| AX-906 | Fusion service | Done | `backend/app/services/container.py`, `backend/app/api/v1/router.py` | AX-106, AX-905 |
| AX-907 | Persistence minimization | Done | `backend/app/persistence/store.py`, `DELETE /v1/profile` | AX-008, AX-906 |
| AX-908 | Local-first/offline mode | Done | `backend/app/services/offline_fallback.py`, `docs/architecture/offline_mode.md` | AX-803, AX-906 |

## Phase 7 — Flutter Android/iOS application

| Task ID | Task | Status | Primary Artifacts | Dependencies |
|---|---|---|---|---|
| AX-701 | Flutter bootstrap | Done | `mobile/aegis_flutter/pubspec.yaml`, `web/`, Android Debug/Release builds verified on Windows (iOS out of scope without macOS/Xcode) | AX-006 |
| AX-702 | App architecture | Done | `mobile/aegis_flutter/lib/domain/`, `lib/data/`, `lib/application/` | AX-701 |
| AX-703 | Navigation and localization | REVIEW | `app_localizations.dart` (`enStrings`/`arStrings` parity + RTL/Bidi + optional Arabic-Indic digits + `SharedPreferences` persistence + `arabic_localization_test.dart` & `url_protection_e2e_test.dart` passing); `SM-A566B` EN/AR verdict parity `true` (`reports/device_run_url_fusion.log`), `adb screencap` in `reports/i18n/` blacked by `FLAG_SECURE` (`AX-805`) | AX-702 |
| AX-704 | Design system | Done | `mobile/aegis_flutter/lib/features/aegis_screens.dart` (`AegisTheme`; `flutter analyze` + `flutter test` passing) | AX-703 |
| AX-705 | Onboarding and consent | Done | `OnboardingConsentScreen`, `AegisAppState.completeOnboarding` | AX-704, AX-008 |
| AX-706 | Dashboard | Done | `SecurityDashboardScreen`, `AegisAppState.refreshDiagnostics`, live `/health` model card (`AVAILABLE`) | AX-704, AX-108 |
| AX-707 | Voice enrollment UI | Done | `VoiceSecurityScreen`, `AegisAppState.startVisibleRecording` / `stopRecordingAndEnroll` wired to `AudioRecord` & `/v1/voice/enroll` | AX-302, AX-705 |
| AX-708 | Voice verification UI | BLOCKED | `VoiceSecurityScreen`, `AegisAppState.runVoiceCheck` (ECAPA + AASIST ORT wired; **Whisper ASR `NOT_IMPLEMENTED_ON_MOBILE`**; `eval_whisper_int8_onnx.py` host INT8 = `38.95 MB` / `642.12 ms` in `reports/whisper_int8_feasibility.json`; `reports/whisper_device_bench.json`: `BLOCKED_REAL_AUDIO_MISSING` — `tests/fixtures/audio/real/` absent) | AX-307, AX-505 |
| AX-709 | URL scanner UI & Link Interception | DONE | `UrlScannerScreen`, `UrlConfirmationScreen`, `UrlProtectionSection`, `url_brand_typosquat.dart`, `url_hybrid_decision.dart`, `url_normalizer.dart`, `domain_intel.dart`, `url_classifier.dart`, `backend_api_client.dart` (Hybrid 4-state `SAFE`/`SUSPICIOUS`/`MALICIOUS`/`UNKNOWN` flow, non-blocking local instant + online deep inspection, brand typosquat/homoglyph parity, EN/AR `UNKNOWN != SAFE` UX); verified by `flutter test` + `pytest` | AX-609 |
| AX-710 | Timeline and explanation UI | REVIEW | `ThreatTimelineScreen`, `LocalRiskFusionRepository` (`166` `[AEGIS_FUSION]` lines on `SM-A566B` + `fusion_and_url_paths_test.dart` passing; local baseline complete, learned DTH-GAT `NOT_IMPLEMENTED_ON_MOBILE`) | AX-108, AX-110 |
| AX-711 | Privacy/settings UI | Done | `PrivacySettingsScreen`, `AegisAppState.deleteAllLocalData` | AX-308, AX-309 |

## Phase 8 — Mobile runtime and native platform capabilities

| Task ID | Task | Status | Primary Artifacts | Dependencies |
|---|---|---|---|---|
| AX-801 | Runtime feasibility test | Done | `research/evaluation/onnx_feasibility.py`, `test_onnx_feasibility.py` (`onnx 1.23.2`, `onnxruntime 1.32.0`, `onnxscript 0.7.2` verified) | AX-410, AX-701 |
| AX-802 | ONNX export | Done | `research/evaluation/run_onnx_export.py`, `models/ecapa_tdnn/ecapa_tdnn.onnx` (dynamic frames `25..2000`, `2690f350...`), `models/aasist/aasist.onnx` (`db02b45e...`), `onnx_optimization_benchmark.py` (FP32 verified; INT8/FP16 benchmarked) | AX-801 |
| AX-803 | Native inference bridge | Done | `AegisOnnxEngine.kt`, `AegisPlatformPlugin.kt` (`onnxruntime-android:1.32.0`, 16-KB ELF `0x4000`, `137.6 MB` PSS, offline release parity verified); iOS Swift out of scope on Windows | AX-802 |
| AX-804 | Audio capture adapter | Done | `AegisPlatformPlugin.kt` (`AudioRecord` 16kHz mono + `EventChannel` RMS stream + runtime `RECORD_AUDIO` permission + buffer zeroing) | AX-707 |
| AX-805 | Android screen protection | Done | `AegisPlatformPlugin.kt` (`FLAG_SECURE`, `filterTouchesWhenObscured`) | AX-701 |
| AX-806 | iOS privacy protection | Done | `AegisPlatformPlugin.swift` (`willResignActive` blur shield) | AX-701 |
| AX-807 | Platform capability matrix | Done | `docs/architecture/platform_capability_matrix.md`, Kotlin/Swift `getCapabilities` | AX-805, AX-806 |
| AX-808 | Secure key storage | Done | `AegisPlatformPlugin.kt` (`AndroidKeyStore`), `AegisPlatformPlugin.swift` (`Keychain`) | AX-711 |
| AX-809 | OS biometric step-up | Done | `AegisPlatformPlugin.kt` (`BiometricPrompt`), `AegisPlatformPlugin.swift` (`LocalAuthentication`) | AX-506, AX-701 |

## Phase 10 — Integration, security, and release QA

| Task ID | Task | Status | Primary Artifacts | Dependencies |
|---|---|---|---|---|
| AX-1001 | End-to-end voice flow | Done | `tests/integration/test_full_voice_workflow_e2e.py` (8 scenarios verified with real `SpeechBrain` ECAPA-TDNN, `clovaai` AASIST, `Whisper` Tiny) | AX-708, AX-803, AX-505 |
| AX-1002 | End-to-end URL flow | Done | `tests/integration/test_url_intelligence_sandbox_and_feeds.py` (URLhaus/OpenPhish feeds, `BoundedHttpSandbox`, SSRF, Flutter UI) | AX-709, AX-904 |
| AX-1003 | Cross-modal scenarios | Done | `tests/integration/test_cross_modal_e2e_scenarios.py` | AX-906 |
| AX-1004 | Mobile permission & system-wide URL QA | REVIEW | Rebuilt `app-arm64-v8a-release.apk` (`129.2MB`); verified 10-URL EN/AR parity, `ACTION_SEND`/`ACTION_VIEW` logs, non-exported `AegisVpnService`, and `AegisIntentAndVpnInstrumentedTest` on `SM-A566B` (`RKCY5005A2T`); interactive OS VPN consent dialog tap & `FLAG_SECURE`-excluded UI screenshots remain manual-tap pending | AX-804, AX-807 |
| AX-1005 | Security testing | Done | `tests/security/test_security_audit_suite.py`, `test_url_ssrf_and_redirects.py`, `test_backend_auth_rate_limit_privacy.py`, TLS production enforcement | AX-604, AX-808, AX-902 |
| AX-1006 | Performance profiling | Review | `research/evaluation/scientific_benchmark.py` (`system_resource_benchmark.json`: ECAPA `141.3ms`, AASIST `202.7ms`, Whisper `217.4ms` CPU) + physical `SM-A566B` (`RKCY5005A2T`) `N=10` & `N=30` benchmarks (`phase3_1_device_validation.json`, `phase3_2_automated_validation.json`: `N=30` ECAPA med `177.02 ms` / p95 `247.67 ms`, AASIST med `529.72 ms` / p95 `740.79 ms`, native heap `15.3 MB -> 100.0 MB -> 15.3 MB`) | AX-803, AX-1001 |
| AX-1007 | Accessibility and localization QA | Done | Bilingual RTL/LTR strings, `flutter analyze`, and `flutter test` (`widget_test.dart`) passing | AX-703, AX-710 |
| AX-1008 | Release build | Review | Signed `app-release.apk` (238.2 MB) + split APKs (`arm64-v8a` 135.2 MB) verified with ORT `1.32.0`, 16-KB ELF alignment (`0x4000`/`0x10000`), and offline inference on `emulator-5554`; iOS out of scope on Windows; Docker daemon stopped locally | AX-1001, AX-1002, AX-1005 |
| AX-1009 | Documentation and incident guide | Done | `installation_and_incident_guide.md`, `16kb_compatibility_report.md`, `memory_comparison_report.md`, `onnx_parity_report.md`, `physical_android_validation_plan.md`, `offline_asr_evaluation.md`, `dataset_evaluation_runbook.md` | AX-1008 |
| AX-1010 | Release readiness review | Done | `docs/architecture/release_readiness_review.md` | AX-1009 |

## Phase 11 — Academic research and publication package

| Task ID | Task | Status | Primary Artifacts | Dependencies |
|---|---|---|---|---|
| AX-1101 | Dataset manifest | Done | `research/datasets/manifest.py`, `research/datasets/prepare_manifests.py` (Step 0 MD5/protocol/split audit + licenses/citations), `dataset_availability_report.json` (`BLOCKED`: `C:\datasets\voxceleb1` and `C:\datasets\asvspoof2019_la` not found on disk) | AX-401 |
| AX-1102 | Speaker evaluation | Review | `research/datasets/prepare_manifests.py` (`evaluate_voxceleb1_official_lists`, `compute_min_dcf`, `compute_roc_auc`), `test_phase12_research_runners.py`; real VoxCeleb1 O/E/H metrics `TBD` (`C:\datasets\voxceleb1\` missing) | AX-310 |
| AX-1103 | Anti-spoof evaluation | Review | `research/training/train_aasist_la.py` (LA train/dev/frozen-eval, `compute_min_tdcf`, `compute_eer_by_attack` A07–A19, `--smoke`, `--resume`, auto CPU/GPU), `run_onnx_export.py` (`--aasist-ckpt`); real LA/DF metrics `TBD` (`C:\datasets\asvspoof2019_la\` missing, `cuda=False`) | AX-409 |
| AX-1104 | URL evaluation | Review | `research/evaluation/url_eval.py`, `research/evaluation/url_live_eval.py` (`url_live_eval_report.json`: OpenPhish 289 + Tranco `947L2` 500 deep-path split, calibrated `F1=0.950355`, `is_placeholder=True` preserved; legacy URLhaus feed `HTTP 410`) | AX-606 |
| AX-1105 | Fusion evaluation | Done | `research/experiments/fusion_ablation.py`, `research/experiments/reports/fusion_ablation_report.json` (synthetic benchmark `Macro-F1=1.0`, `agreement=1.0`; real telemetry `TBD`) | AX-109, AX-906 |
| AX-1106 | Ablation study | Done | `research/experiments/fusion_ablation.py`, `tests/unit/test_research_fusion_ablation.py`, `fusion_ablation_report.json` (`speaker_only Macro-F1=0.733333`) | AX-1102..AX-1105 |
| AX-1107 | Mobile benchmark report | Review | Physical `SM-A566B` (`RKCY5005A2T`) Phase 3.1/3.2 device validation & `N=30` benchmark (`reports/phase3_1_device_validation.json`, `reports/phase3_2_automated_validation.json`, `docs/PHASE_3_2_AUTOMATED_VALIDATION_REPORT.md`: `13/13 am instrument` in-place passed, ECAPA `N=30` med `177.02 ms`, AASIST `N=30` med `529.72 ms`); manual interactive spoken tests `A–H` await user execution (`AX-1006`) | AX-1006 |
| AX-1108 | DTH-GAT research gate | Done | `docs/research_methodology/dth_gat_gate.md` (`BLOCKED_PENDING_DATASET`, `NOT_IMPLEMENTED_ON_MOBILE`) | AX-1105, AX-1106 |
| AX-1109 | IEEE paper draft | Done | `docs/research_methodology/ieee_paper_draft.md` (measured URL/CPU/ablation/emulator baseline populated; absent corpora & physical handset preserved as `TBD`; flagged non-publication-ready) | AX-1101 to AX-1108 |
| AX-1110 | Reproducibility release | Done | `docs/research_methodology/reproducibility_guide.md`, `tests/unit/test_phase12_research_runners.py` | AX-1109 |

## System-Wide URL Protection (Link Interception + Local VpnService)

| Task ID | Task | Status | Primary Artifacts | Dependencies |
|---|---|---|---|---|
| AX-1201 | System-wide URL protection audit & design docs | DONE | `docs/SYSTEM_WIDE_URL_PROTECTION_AUDIT.md`, `docs/SYSTEM_WIDE_URL_PROTECTION_ARCHITECTURE.md`, `docs/SYSTEM_WIDE_URL_PROTECTION_TEST_PLAN.md`, `docs/SYSTEM_WIDE_URL_PROTECTION_LIMITATIONS.md` | AX-709 |
| AX-1202 | URL normalization, SSRF & domain-only classifier pipeline | DONE | `url_normalizer.dart`, `domain_intel.dart`, `url_redirect_resolver*.dart`, `aegis_app_state.dart`, `url_protection_pipeline_test.dart` (`18` Flutter tests passing) | AX-601..AX-609 |
| AX-1203 | Android Link Interception (`ACTION_SEND`, `ACTION_VIEW`) & Confirm UX | DONE | `AndroidManifest.xml`, `AndroidIntentUrlExtractor.kt`, `AegisPlatformPlugin.kt`, `UrlConfirmationScreen`, `url_protection_e2e_test.dart`, verified live on `SM-A566B` | AX-1202 |
| AX-1204 | Android Local `VpnService` (DNS/SNI packet inspector & blocklist) | REVIEW | `AegisVpnService.kt`, `AegisPacketInspector.kt`, `DomainBlocklistMatcher.kt`, `AegisVpnState.kt`, `UrlProtectionUnitTest.kt`, `AegisIntentAndVpnInstrumentedTest.kt`; unit/instrumented tests pass, live interactive OS VPN consent & browsing QA on `SM-A566B` awaits manual user dialog approval | AX-1201 |

## Advanced Development Enhancement Roadmap (12 Phases)

| Phase / ID | Objective | Status | Primary Deliverables | Dependencies |
|---|---|---|---|---|
| `ADV-P01` | Phase 1: Full architecture & security audit (no source edits) | Done | `docs/AEGIS_X_ADVANCED_DEVELOPMENT_AUDIT.md`, `AEGIS_X_EVENT_DRIVEN_ARCHITECTURE.md`, `AEGIS_X_PLATFORM_CAPABILITY_MATRIX.md`, `AEGIS_X_SECURITY_HARDENING.md`, `AEGIS_X_RESEARCH_EVALUATION_PLAN.md`, `AEGIS_X_DEVELOPMENT_ROADMAP.md` | None |
| `ADV-P02` | Phase 2: Event-driven core, Dart `SlidingWindowStore`/`AlertManager`, `UNKNOWN` URL calibration fix | Done | `AegisEventBus` (Dart & Python), `ServiceContainer.event_bus`, `performBiometricStepUp` EventBus, `AegisClock`, `SlidingWindowStore`, `LocalRiskFusionRepository` 24-permutation parity, `AegisAlertManager`, `UNKNOWN` URL calibration, single-sink diagnostic bridge, `test_event_driven_core.py`, `event_driven_core_test.dart` (`flutter analyze`, `flutter test +28`, `pytest 113 passed`, `docs/PHASE_2_COMPREHENSIVE_TEST_REPORT.md`) | `ADV-P01` |
| `ADV-P03` | Phase 3, 3.1 & 3.2: Audio security, ONNX parity, physical `SM-A566B` QA & automated suite | Review | `VoiceSecurityEngine`, `ArabicScamIndicatorAnalyzer`, `restorePersistedEnrollment()`, `PHASE_3_2_AUTOMATED_VALIDATION_REPORT.md`, `PHASE_3_2_MANUAL_TEST_CHECKLIST.md`, `phase3_2_automated_validation.json`, `phase3_2_test_metrics.json` (`13/13` in-place `SM-A566B` instrumented tests, `N=30` benchmark, full regression passing); **Verdict: `READY_FOR_MANUAL_VALIDATION`** (VoxCeleb1/ASVspoof & manual tests `A–H` pending user) | `ADV-P02` |
| `ADV-P04` | Phase 4: Mobile URL brand typosquatting parity, Hybrid URL Intelligence Architecture (Local Instant + Online Deep Inspection + deterministic `HybridUrlRiskDecisionEngine`, `SAFE`/`SUSPICIOUS`/`MALICIOUS`/`UNKNOWN` with `UNKNOWN != SAFE`, TTL cache, EN/AR UX) | Done | `ai_engine/contracts.py`, `ai_engine/url/decision.py`, `features.py`, `classifier.py`, `resolver.py`, `inspector.py`, `backend/app/api/v1/router.py`, `contracts/openapi/aegis_x_api.yaml`, `contracts/fixtures/url_*.json`, `lib/data/url_brand_typosquat.dart`, `url_hybrid_decision.dart`, `backend_api_client.dart`, `aegis_app_state.dart`, `app_localizations.dart`, `aegis_screens.dart`, `test_url_brand_typosquat_parity.py`, `test_hybrid_url_intelligence.py`, `url_brand_typosquat_parity_test.dart`, `hybrid_url_intelligence_test.dart` | `ADV-P02` |
| `ADV-P05` | Phase 5: Android Overlay & Accessibility contextual App Risk Profiler | Ready | Kotlin `AppRiskProfiler`, `AegisPlatformPlugin.kt`, UI risk cards | `ADV-P02` |
| `ADV-P06` | Phase 6: Financial Fraud Risk Engine, Campaign Correlation & Adaptive Risk | Backlog | `ai_engine/fusion/`, `lib/domain/` | `ADV-P02`, `ADV-P05` |
| `ADV-P07` | Phase 7: QR Code Security & Scam Conversation Intelligence (EN / MSA / Egyptian AR) | Backlog | `ai_engine/scam/`, `ai_engine/qr/`, Flutter scanner/analyzer UI | `ADV-P04`, `ADV-P06` |
| `ADV-P08` | Phase 8: Unified Security Dashboard & Chronological Incident Timeline (EN/AR RTL) | Backlog | `SecurityDashboardScreen`, `ThreatTimelineScreen` | `ADV-P05`..`ADV-P07` |
| `ADV-P09` | Phase 9: Encrypted hash-chained local audit store, Biometric App Lock & offline sync | Backlog | `AegisPlatformPlugin.kt`/`.swift`, encrypted local repository | `ADV-P08` |
| `ADV-P10` | Phase 10: Scientific evaluation (INT8/FP16 trade-offs, 24+ permutation suites; VoxCeleb/ASVspoof gated) | Backlog | `research/evaluation/`, `research/experiments/` | `ADV-P03`, `ADV-P06` |
| `ADV-P11` | Phase 11: Android physical-device QA (`SM-A566B`, interactive VPN Scenario 3, overlay/QR/battery) | Backlog | `scripts/`, `reports/`, `physical_android_report.json` | `ADV-P09`, `ADV-P10` |
| `ADV-P12` | Phase 12: iOS MethodChannel parity, Share Extension & Xcode macOS build gate | Blocked | `AegisPlatformPlugin.swift`, Share Extension (blocked locally on Windows host without macOS/Xcode) | `ADV-P09` |
