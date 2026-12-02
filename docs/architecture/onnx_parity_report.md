# AEGIS-X — ONNX Parity, Quantization & Local ASR Technical Report

**Date:** 2026-11-28  
**Runtime Versions:** Python `onnxruntime 1.32.0` / `torch 2.12.0+cpu` / Android `com.microsoft.onnxruntime:onnxruntime-android:1.32.0`

## 1. Exported FP32 Production Artifacts (`models/`)

| Model | File | Size (bytes) | SHA-256 | Input / Output Shapes | Python ORT vs PyTorch Parity |
|---|---|---|---|---|---|
| **ECAPA-TDNN** (`SpeechBrainECAPATDNN`) | `models/ecapa_tdnn/ecapa_tdnn.onnx` | 83,743,255 | `2690f350344aae927ff3119d3eedd66b2f67f89512a61fff8f50adcb8963f9ad` | `fbank: [1, 80, 25..2000]` → `embedding: [1, 192]` | 201f: `1.71e-07` (`cos=1.0000001`), 801f: `2.49e-07` |
| **AASIST** (`UpstreamAASISTModel`) | `models/aasist/aasist.onnx` | 2,180,062 | `db02b45e5c767a951e73bbf5ab013a0da39274753543124e8467d4e136bceb97` | `waveform: [1, 1, 64600]` → `logits: [1, 2]` | max abs `1.431e-06`, max rel `2.77e-07` |

## 2. Android ORT `1.32.0` Instrumented Numerical Parity (`emulator-5554`)

Verified via `connectedDebugAndroidTest` (`3/3` passed, `0` failed):

- **ECAPA-TDNN SpeechBrain fbank `[1, 80, 201]`**: max diff vs Python `torchaudio` (`180 Hz`) = **`3.433e-5`**.
- **ECAPA-TDNN 192-D embedding (19-harmonic wave, `float64` timegrid parity)**: **`cosine_similarity = 0.99999450`**, **`max_abs_diff = 7.054e-4`** (`117.5 ms`).
- **ECAPA-TDNN speaker discrimination**: same-input cosine `1.000` (`MATCH`) vs complex FM wave `0.2242` (`UNCERTAIN`).
- **AASIST `[1, 1, 64600]` → `[1, 2]`**: Android logits `[-5.1797132, 4.512234]` vs PyTorch `[-5.1797128, 4.5122342]`, logit diffs `[4.77e-7, 0.0]`, spoof probability `0.99993822` (prob diff **`2.47e-8`**, `321.2 ms`).
- **Missing / Corrupt Model Guard**: Both missing asset paths and truncated `.onnx` files returned `available=false`, `status=MODEL_UNAVAILABLE`, `score=null`.

## 3. Quantization & Precision Evaluation (`research/evaluation/onnx_optimization_benchmark.py`)

| Model | Precision | Size (bytes) | Mean / p95 CPU (ms) | Parity vs PyTorch | Decision |
|---|---|---|---|---|---|
| ECAPA-TDNN | **FP32** | 83,750,462 | 87.95–847.56 / 1114.34 | `cos=1.0`, `max_diff=1.5e-7` | **Retained for Production** |
| ECAPA-TDNN | INT8 Dynamic (`QUInt8`) | 21,572,440 (-74.2%) | 466.03 / 535.79 | `cos=0.99135`, `max_diff=0.02354` | Held pending VoxCeleb EER calibration |
| ECAPA-TDNN | FP16 | — | — | Topological error (`Shape` opset-18) | Rejected |
| AASIST | **FP32** | 2,180,062 | 121.77 / 164.81 | `max_diff=4.8e-7` | **Retained for Production** |
| AASIST | INT8 Dynamic (`QUInt8`) | 1,259,267 | 217.58 / 351.71 | `max_diff=0.49963` | Rejected (unacceptable logit drift & slower CPU) |
| AASIST | FP16 | — | — | Topological error (`Squeeze` opset-18) | Rejected |

## 4. Voice Verification Integrity & Local Android ASR Assessment

- **Offline Missing Liveness Guard (`AX-708` / Task 3)**: When backend Whisper ASR is unreachable (`livenessStatus == UNAVAILABLE`), `AegisAppState.runVoiceCheck()` now enforces `stepUpRequired = true` regardless of `financialAction`, ingests `CHALLENGE_LIVENESS:UNAVAILABLE` into `LocalRiskFusionRepository`, and promotes `RecommendedAction.requireStepUpAuth` with `RiskLevel.insufficientEvidence` when score `< 0.35`. Missing liveness is never silently treated as pass.
- **Local Android ASR Option Evaluation (Pre-replacement Architecture Note)**:
  1. `android.speech.SpeechRecognizer` (Android SDK): zero APK size cost, but online fallback behavior varies by OEM and does not guarantee local-only audio retention on all vendor implementations (`PRIVACY_BASELINE` violation risk unless `EXTRA_PREFER_OFFLINE` strictly enforced & verified).
  2. **Vosk (`alphacephei/vosk-android-api`, Apache-2.0)**: ~40–50 MB per language (`en` + `ar` = ~90 MB), fully offline deterministic Kaldi recognizer, weak cross-dialect Arabic accuracy.
  3. **Whisper Tiny ONNX (`openai/whisper-tiny`, MIT)**: ~150 MB encoder/decoder + greedy token loop; bilingual `en`/`ar` aligned with backend; requires separate encoder/decoder kv-cache ORT integration (~+150 MB APK weight).
  - **Recommendation**: Preserve **backend `WhisperTransformersAsrEngine`** as the verified ASR path while keeping offline verification strictly gated by `stepUpRequired = true` (`BiometricPrompt`) until bilingual accuracy + APK budget warrant packaging Vosk or quantized Whisper Tiny ORT.

## 5. Dataset & Human Evaluation Status

- Consented multi-speaker human recordings, VoxCeleb, and ASVspoof 2019 remain absent locally (`EER`, `FAR`, `FRR`, `APCER`, `BPCER` = `TBD`; never fabricated).
