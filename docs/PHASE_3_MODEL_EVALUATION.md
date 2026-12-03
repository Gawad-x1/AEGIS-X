# AEGIS-X — Phase 3: Model Evaluation, Datasets & Robustness Report

**Date:** 2026-12-03  
**Benchmark Script:** `C:\Python314\python.exe -m research.evaluation.phase3_audio_benchmark`  
**Output Artifact:** [phase3_audio_benchmark_report.json](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/reports/phase3_audio_benchmark_report.json)

---

## 1. Dataset Availability & License Status (Truthful Inventory)

| Dataset / Fixtures | Target Task | License | Local Path | Status |
|---|---|---|---|---|
| **VoxCeleb1 (`O`, `O-cleaned`, `E`, `H`)** | Speaker Verification (`ECAPA-TDNN`) | CC BY 4.0 (academic access) | `C:\datasets\voxceleb1` | **BLOCKED_DATASET_MISSING** |
| **ASVspoof 2019 LA / 2021 DF** | Anti-Spoofing (`AASIST` / `RawNet2`) | ODC-By v1.0 | `C:\datasets\asvspoof2019_la` | **BLOCKED_DATASET_MISSING** |
| **Real 5s 16 kHz Mono Speech Fixtures** | Physical On-Device Whisper / ASR Bench | Consented user fixtures | `tests/fixtures/audio/real` | **BLOCKED_FIXTURES_MISSING** |
| **Synthetic & Curated Phase 3 Stress Fixtures** | Robustness, Calibration Sanity & Arabic Rules | Internal reproducible fixtures | Generated in `phase3_audio_benchmark.py` | **EVALUATED (Non-Corpus Stress Only)** |

> [!IMPORTANT]
> Real-world EER, minDCF, FAR, FRR, and min t-DCF metrics require mounting the missing VoxCeleb1 and ASVspoof 2019/2021 corpora. No real-corpus accuracy claims are fabricated.

---

## 2. Models & Measured Host CPU ONNX Performance

Measured directly on packaged `.onnx` artifacts using `onnxruntime` CPUExecutionProvider (`3.0s` 16 kHz mono input, `5` runs after warmup in [phase3_audio_benchmark_report.json](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/reports/phase3_audio_benchmark_report.json) + reference [whisper_int8_feasibility.json](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/reports/whisper_int8_feasibility.json)):

| Model | Artifact Size | Median Latency (Host CPU) | P95 Latency (Host CPU) | RSS Before -> After | Status / Role |
|---|---|---|---|---|---|
| **SpeechBrain ECAPA-TDNN (`ecapa_tdnn.onnx`)** | `79.86 MB` | `137.911 ms` | `141.319 ms` | `283.88 MB -> 469.86 MB` | Speaker identity embedding (`192-D`, `MEASURED_HOST_CPU`) |
| **ClovaAI AASIST (`aasist.onnx`)** | `2.08 MB` | `198.633 ms` | `214.435 ms` | `317.75 MB -> 565.70 MB` | Anti-spoof detection (`MEASURED_HOST_CPU`) |
| **Whisper Tiny INT8 (`whisper_tiny_int8_onnx`)** | `38.95 MB` total | `642.12 ms` (`5s` / 20 tok ref) | N/A | `80.13 MB -> 362.62 MB` | Backend / offline feasibility reference (`BLOCKED` on mobile pending real speech & `SM-A566B` bench) |

### Whisper Model Sizing Evaluation (Arabic / Egyptian Arabic)
- Keeping `openai/whisper-tiny` (and `whisper_tiny_int8_onnx` at `38.95 MB`) for constrained mobile/backend fallback avoids expanding APK/RAM beyond budget (~`282 MB` RSS delta on host for INT8 encoder+decoder), whereas upgrading to `whisper-base` or `whisper-small` is deferred to backend/cloud inference because mobile APK/RAM constraints on target Android handsets cannot accommodate larger multilingual Whisper decoders without exceeding memory budgets.
- Accordingly, transcription remains **strictly optional**, never blocking ECAPA-TDNN or AASIST.

---

## 3. Controlled Synthetic Robustness & Calibration Checks

*(Labelled `SYNTHETIC_STRESS_TEST_NOT_REAL_CORPUS`; validates pipeline math, resampling, quality gates, and threshold calibrator behavior rather than acoustic generalization.)*

| Stress Case | Input Format | Quality Status | Measured Duration | Measured SNR (dB) | Silence Ratio |
|---|---|---|---|---|---|
| `clean_16k_mono_2s` | `16 kHz` mono | `OK` | `2.0 s` | `113.62` | `0.0` |
| `downsample_44k_stereo_2s` | `44.1 kHz` stereo | `OK` | `2.0 s` | `101.17` | `0.0` |
| `upsample_8k_mono_2s` | `8 kHz` mono | `OK` | `2.0 s` | `130.74` | `0.0` |
| `noisy_snr_stress_2s` | `16 kHz` noisy | `LOW_SNR` | `2.0 s` | `2.07` | `0.0` |
| `short_0.5s` | `16 kHz` `0.5s` | `TOO_SHORT` | `0.5 s` | `113.62` | `0.0` |
| `silent_2s` | `16 kHz` zeros | `SILENCE` | `2.0 s` | `null` | `1.0` |

- **Calibration Pipeline Sanity (`SpeakerThresholdCalibrator`):** Verified EER/threshold computation on synthetic score trials (`accept_threshold=0.74`, `uncertain_low_threshold=0.69`, `validation_eer=0.0` on disjoint synthetic scores).
- **Egyptian Arabic / Mixed EN-AR Scam Indicator Suite:** `TP=3`, `TN=2`, `FP=0`, `FN=0` across curated benign financial mentions (`"أنا رايح البنك أسحب فلوس النهارده"`, `"محتاج تشرحلي يعني إيه OTP"`) and scam/RAT/OTP coercion lures.
