# AX-1010 — Release Readiness Review (Post-Optimization Android Release & Research Gate)

**Review Date:** 2026-11-28  
**Overall Release Status:** **ANDROID EMULATOR-VERIFIED PRE-RELEASE** (Python Core, Backend FastAPI + AI Models, Flutter App, ORT `1.32.0` 16-KB Aligned Signed Release APKs, Memory Optimization, and Emulator `AudioRecord` + KeyStore Deletion Verified; **Blocked for Production MVP Rollout** on Physical Android Device QA, Licensed VoxCeleb/ASVspoof Datasets, and Balanced URL Corpus Calibration).

## 1. Verified Components (Measured & Observed Passing)

- **Contracts, Core Fusion & Tests (`AX-004`–`AX-110`):** JSON Schema v1.0.0, OpenAPI 3.1.0, Pydantic v2, Dart parity, sliding window, 24-permutation invariance verified.
- **Audio & Voice Pipeline (`AX-201`–`AX-507`):** Real `SpeechBrain ECAPA-TDNN` (`0575cb64...`), `ClovaAI AASIST` (`51d2d9cf...`), and `OpenAI Whisper Tiny` (`models/whisper_tiny/`) verified across all 8 E2E voice scenarios (`test_full_voice_workflow_e2e.py`).
- **On-Device Android ONNX Runtime Mobile (`AX-801`–`AX-809`):**
  - Exported FP32 dynamic-frame `ecapa_tdnn.onnx` (`2690f350...`, `[1, 80, 25..2000]`) and `aasist.onnx` (`db02b45e...`, `[1, 1, 64600]`).
  - Upgraded to **`com.microsoft.onnxruntime:onnxruntime-android:1.32.0`** + `useLegacyPackaging=false`; fixed `libonnxruntime4j_jni.so` `LOAD p_align` from `0x1000` → `0x4000`, eliminated Android 17 `16 KB` compatibility dialog (`HAS_16KB_COMPAT_DIALOG: False`), verified `zipalign -c -P 16 4` exit `0`.
  - Instrumented emulator parity (`3/3` passed): ECAPA 192-D `cos_sim=0.99999450`, AASIST prob diff `2.47e-8`, live `AudioRecord` `32,000` samples @ 16 kHz, missing/corrupt model fallback `MODEL_UNAVAILABLE`.
  - Release memory optimization: `507,055 KB` → **`137,625 KB` PSS (`-72.9%`)**, `635,380 KB` → **`267,352 KB` RSS (`-57.9%`)**, `438,204 KB` → **`57,656 KB` Native Heap (`-86.8%`)**.
  - Offline verification safety (`AX-708`): missing backend liveness strictly enforces `stepUpRequired = true` + `INSUFFICIENT_EVIDENCE` / `REQUIRE_STEP_UP_AUTH`.
  - Live `AndroidKeyStore` profile deletion verified on `app-release.apk` (`emulator-5554`): post-delete verification returns `UNCERTAIN` with `score=null`.
- **Signed Release APKs Verified (`apksigner` V2 RSA-2048):**
  - Universal `app-release.apk`: `238,155,625` bytes (`227.1 MB`)
  - ARM64 split `app-arm64-v8a-release.apk`: `135,217,917` bytes (`129.0 MB`)
- **URL Intelligence (`AX-601`–`AX-609`):** SSRF guard, redirect resolver, `BoundedHttpSandbox` (APK magic-byte & password-form checks, execution disabled), `OpenPhishFeedAdapter` live feed check, `UrlHausFeedAdapter` `Auth-Key` support (for Oct-2026 abuse.ch `410` API change).

## 2. Open Blockers Before Final Production Release Gate

| Gate | Status | Missing Requirement |
|---|---|---|
| `AX-1004` / `AX-1107` Physical Android Handset QA | **Blocked** | No physical Android device attached; live human mic, hardware StrongBox `BiometricPrompt`, thermal, CPU, & battery profiling pending (`physical_android_validation_plan.md`) |
| `AX-1102` / `AX-1103` VoxCeleb & ASVspoof Evaluation | **Blocked (Pending Datasets)** | Consented multi-speaker recordings, VoxCeleb, & ASVspoof corpora absent (`EER/FAR/FRR/APCER/BPCER/ACER` = `TBD`) |
| `AX-606` Production URL Classifier Calibration | **Review / Placeholder** | URLhaus `Auth-Key` feed + full-path benign corpus needed alongside OpenPhish+Tranco before setting `is_placeholder = False` |
| `AX-1008` Docker Container Deployment & iOS | **Pending / Out of Scope** | Docker Desktop daemon stopped locally; iOS Xcode build out of scope on Windows |
| `AX-810` Offline Android ASR | **Design Only** | Evaluated `Whisper Tiny ONNX` vs Vosk/SpeechRecognizer (`offline_asr_evaluation.md`); backend Whisper retained cleanly |
