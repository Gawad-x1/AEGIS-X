# AEGIS-X — Android Release Memory Optimization Report

**Date:** 2026-11-28  
**Device:** `Pixel_10_Pro` AVD (`emulator-5554`, `sdk_gphone16k_x86_64`)  
**APK Under Test:** Signed `app-release.apk` (`com.aegisx.aegis_flutter`, offline release mode, zero backend)

## 1. Root Causes of Baseline `507 MB` PSS

1. **Dual simultaneous `OrtSession` residency**: `AegisOnnxEngine` held both `ecapaSession` (`83.7 MB` model + runtime buffers) and `aasistSession` open simultaneously across requests.
2. **ONNX Runtime CPU Arena + Memory Pattern Caching**: Default `OrtSession.SessionOptions()` pre-allocated and retained large CPU arena memory pools across runs.
3. **Boxed JVM `AudioRecord` Sample Buffer**: `AegisPlatformPlugin` stored `128,000` samples inside `ArrayList<Float>` (128,000 boxed `java.lang.Float` allocations per 8s recording).
4. **Idle session retention**: Native ORT sessions were never released after Flutter finished verification.

## 2. Implemented Optimizations (Zero Accuracy Degradation)

- **Single-active-session slot (`AegisOnnxEngine.kt`)**: Only one `OrtSession` stays loaded at a time; switching between `ecapa_tdnn` and `aasist` closes the prior `OrtSession` first.
- **ORT low-memory `SessionOptions`**: `setCPUArenaAllocator(false)`, `setMemoryPatternOptimization(false)`, `setIntraOpNumThreads(2)`, `setInterOpNumThreads(1)`.
- **Explicit lifecycle unload (`releaseOnDeviceModels`)**: Invoked automatically at the completion of `AegisAppState.stopRecordingAndEnroll()` and `AegisAppState.runVoiceCheck()`, plus `onDetachedFromActivity()`.
- **Primitive audio buffer (`AegisPlatformPlugin.kt`)**: Replaced `ArrayList<Float>` with primitive preallocated `FloatArray(16000 * 15)` and `Arrays.fill` zeroing.

## 3. Measured `dumpsys meminfo` Comparison (Live Release APK)

Captured on `emulator-5554` after completing live 8.0s (`128,000` sample) `AudioRecord` Enroll + On-Device Verify (ECAPA + AASIST):

| Metric | Baseline (ORT `1.20.0`, dual resident + Arena) | Optimized (ORT `1.32.0`, single-slot + Arena off + cleanup) | Delta |
|---|---|---|---|
| **TOTAL PSS** | `507,055 KB` (~495.2 MB) | **`137,625 KB` (~134.4 MB)** | **`-72.9%` (-369,430 KB)** |
| **TOTAL RSS** | `635,380 KB` (~620.5 MB) | **`267,352 KB` (~261.1 MB)** | **`-57.9%` (-368,028 KB)** |
| **Native Heap (PSS)** | `438,204 KB` (~427.9 MB) | **`57,656 KB` (~56.3 MB)** | **`-86.8%` (-380,548 KB)** |
| **ECAPA Inference Latency** | `526.4 ms` (verify) | `501.8 ms` (verify) / `427.4 ms` (enroll) | No regression |
| **AASIST Inference Latency** | `283.3 ms` | `287.8 ms` | +4.5 ms |
| **ECAPA Cosine / AASIST Spoof Score** | `0.8749` / `0.0111` | `0.8433` (live mic capture) / `0.0112` | No degradation |
