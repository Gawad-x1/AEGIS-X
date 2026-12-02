# AEGIS-X — Phase B: Offline Android ASR Architecture Evaluation

**Date:** 2026-11-28  
**Current Verified Path:** Backend `WhisperTransformersAsrEngine` (`openai/whisper-tiny`, `151.1 MB` safetensors, `local_files_only=True`)  
**Offline Safety Status:** Implemented & unit-tested (`livenessStatus == UNAVAILABLE` enforces `stepUpRequired = true` + `RiskLevel.insufficientEvidence` / `RecommendedAction.requireStepUpAuth`).

## 1. Architecture Comparison for ONNX Runtime Mobile (`1.32.0`)

| Option | Weight / Artifact Footprint | Bilingual Support (`en` + `ar`) | Offline & Privacy Guarantee | ONNX Runtime Mobile `1.32.0` Integration Effort | Recommendation |
|---|---|---|---|---|---|
| **Backend `WhisperTransformersAsrEngine` (Current Primary)** | 0 MB in APK (`151.1 MB` on backend host) | Bilingual (`en` + `ar`) | Raw audio zeroed post-inference; TLS + JWT gated | Already verified in `test_full_voice_workflow_e2e.py` | **Retain as Primary** |
| **Whisper Tiny ONNX (Split Encoder + Decoder + KV-cache)** | `~151 MB` FP32 / `~42–55 MB` Dynamic INT8 (encoder + decoder + embeddings) | Bilingual (`en` + `ar`) | 100% on-device | Requires HuggingFace Optimum ONNX export + 50,257-vocab BPE tokenizer (`vocab.json` + `merges.txt`, `1.33 MB`) + autoregressive decoding loop in Kotlin | **Best Future Offline Target** (only after INT8 WER check) |
| **Vosk (`kaldi` ARM/x86 AAR + model ZIPs)** | `~40–50 MB` per language (`~90 MB` for `en` + `ar`) | Requires separate En + Ar models | 100% on-device | Separate JNI C++ runtime alongside ORT Mobile (additional ELF maintenance & APK bloat) | Not recommended |
| **Android `SpeechRecognizer` (`RecognizerIntent`)** | 0 MB in APK | System-dependent | **Weak**: `EXTRA_PREFER_OFFLINE` silently falls back to cloud on unsupported OEMs/packs | High privacy risk if vendor routes voice audio off-device | **Rejected** without OEM pack verification |

## 2. Recommended Whisper Tiny ONNX Integration Blueprint (Future `AX-810`)

Measured checkpoint metadata on disk (`models/whisper_tiny/config.json`):
- Architecture: `WhisperForConditionalGeneration` (`d_model=384`, `encoder_layers=4`, `decoder_layers=4`, `num_mel_bins=80`, `vocab_size=51865`, `max_source_positions=1500`).
- **80-bin Log-Mel Compatibility**: Shares `16 kHz` `n_fft=400`, `hop_length=160` STFT geometry with `AegisOnnxEngine.kt` (`Whisper` uses Slaney normalization + `ln` instead of SpeechBrain's HTK `log10` — must use separate normalization path, never share the `log10` fbank buffer).
- **Memory Budget Constraint**: Loading a single-slot encoder (`~35 MB` INT8) -> releasing -> loading autoregressive decoder (`~40 MB` INT8) fits cleanly under our `AegisOnnxEngine` single-active-session architecture (`< 180 MB` PSS) only when **Dynamic INT8 quantized** and verified for bilingual WER (`en` + `ar`) against the PyTorch baseline.

## 3. Integrity Invariant When Offline ASR Is Unavailable

Until an on-device ASR checkpoint passes accuracy & memory gates:
1. `AegisAppState.runVoiceCheck()` explicitly reports `livenessStatus = EventStatus.unavailable` and never substitutes speech synthesis/energy telemetry for spoken phrase transcription.
2. `stepUpRequired` is forced `true` whenever `livenessStatus == EventStatus.unavailable`.
3. `LocalRiskFusionRepository.evaluateWindow()` inspects `unscored` signals and promotes `RecommendedAction.none` → **`RecommendedAction.requireStepUpAuth`** (`RiskLevel.insufficientEvidence`), preventing silent authentication without challenge verification.
