# AEGIS-X

**AEGIS-X** is an order-agnostic, cross-modal zero-trust defense research prototype for Android and iOS combining:

1. **Speaker Identity Verification** (ECAPA-TDNN — planned Phase 3)
2. **Audio Anti-Spoofing** (AASIST + RawNet2 baseline — planned Phase 4)
3. **Challenge-Response Liveness** (with documented non-cryptographic limits — planned Phase 5)
4. **URL Intelligence & SSRF-Safe Inspection** (planned Phase 6)
5. **Order-Agnostic Cross-Modal Risk Fusion Engine** (baseline implemented in Phase 1)
6. **Platform-Aware Mobile Endpoint Protection** (Flutter + Kotlin/Swift bridges — planned Phases 7–8)

## Current Implementation Status

- **Phase 0 (Architecture, Contracts, Quality Gates):** Implemented (`AX-001` through `AX-008`).
- **Phase 1 (Core Risk Engine & Event Processing):** Implemented (`AX-101` through `AX-110`).
- **Phase 2 (Audio Ingestion & Preprocessing):** Implemented (`AX-201` through `AX-206`).
- **Phase 3 (Speaker Verification — ECAPA-TDNN):** Implemented (`AX-301` through `AX-310`; weights unbundled, returns `MODEL_UNAVAILABLE` until verified checkpoint provided).
- **Phase 4 (Audio Anti-Spoofing — AASIST & RawNet2):** Implemented (`AX-401` through `AX-410`; weights unbundled, returns `MODEL_UNAVAILABLE` until verified checkpoint provided).
- **Phase 5 (Challenge-Response & Voice Decision Fusion):** Implemented (`AX-501`–`AX-505`, `AX-507` Done; `AX-506` policy & interface implemented awaiting `AX-809` native biometric wiring).
- **Phase 6 (URL Intelligence & SSRF-Safe Inspection):** Implemented (`AX-601`–`AX-609` Done; mobile `PureDartUrlClassifier`, Link Interception via `ACTION_SEND`/`ACTION_VIEW`, Local Android `VpnService` DNS/SNI guard, and `CONFIRM` warning UX documented in `docs/SYSTEM_WIDE_URL_PROTECTION_ARCHITECTURE.md`).
- **Phase 7 & 8 (Flutter App, Native Kotlin/Swift Bridges & ONNX Feasibility):** Pure-Dart state, Arabic/English localization, local fusion, 11 Flutter screens, Android Kotlin & iOS Swift bridges, and ONNX operator feasibility implemented; `flutter pub get`, Flutter widget/build runs, and ONNX parity execution require network/device tooling (`AX-701`, `AX-802`).
- **Phase 9 (FastAPI Backend & Offline-First Services):** Implemented (`AX-901`–`AX-908` Done).
- **Phase 10 & 11 (QA, Security Review, Research & Reproducibility):** Cross-modal/security suites, installation/release docs, fusion ablation harness, DTH-GAT gate, and IEEE paper scaffold implemented; real-dataset benchmarks (`TBD`) and physical Android/iOS builds remain gated on external datasets, `flutter pub get`, `onnxruntime`, and macOS/mobile hardware. See [TASK_TRACKER.md](docs/TASK_TRACKER.md).

## Repository Layout

- `contracts/` — Canonical versioned JSON Schemas, shared parity fixtures, and OpenAPI 3.1 contract (`AX-004`, `AX-005`).
- `ai_engine/` — Core AI & fusion packages (`fusion/`, `explainability/`, internal module contracts).
- `backend/` — FastAPI schema mirrors and future service endpoints (`AX-901+`).
- `mobile/aegis_flutter/` — Clean-architecture Flutter/Dart domain models and repository interfaces (`AX-004`, `AX-005`; full Flutter UI/runtime in Phase 7+).
- `docs/` — Repository audit, system architecture, threat model, development guide, privacy baseline, and task tracker.
- `tests/` — Unit, security/privacy, and permutation test suites.

## Quick Verification

```powershell
# Python unit, security, and permutation tests
python -m pytest

# Dart contract analysis and parity tests
C:\dev\flutter\bin\cache\dart-sdk\bin\dart.exe analyze mobile/aegis_flutter
C:\dev\flutter\bin\cache\dart-sdk\bin\dart.exe run mobile/aegis_flutter/test/contracts/event_contract_test.dart

# Flutter tests & Android Kotlin JUnit tests (run from subst X: if path contains non-ASCII chars)
cd mobile\aegis_flutter
flutter analyze --no-pub
flutter test --no-pub
cd android
.\gradlew.bat testDebugUnitTest --no-daemon
```
