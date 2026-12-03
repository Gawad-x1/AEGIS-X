# AEGIS-X Phase 3.1 Physical Android Validation Report

**Date:** 2026-12-03  
**Target Device:** Samsung `SM-A566B` (Serial: `RKCY5005A2T`, Android `17` / API `37`, `arm64-v8a`, `7,416 MB` RAM)  
**Overall Validation Verdict:** **PARTIAL (Automated Hardware, ONNX, Security, Memory & Runtime Checks PASSED; Multi-Speaker Human Speech & Interactive Dialog Taps Remain Manual)**

---

## 1. Executive Summary

Phase 3.1 validated the real on-device Phase 3 audio & voice security pipeline on a physical Samsung `SM-A566B` handset (`RKCY5005A2T`). Real hardware tests confirmed:
- On-device `libonnxruntime.so` (`onnxruntime-android:1.32.0`) runs both `ecapa_tdnn.onnx` (`79.86 MiB`) and `aasist.onnx` (`2.08 MiB`) directly on `arm64-v8a` CPU with close numerical parity against Python PyTorch references (`ECAPA 192-D cosine = 0.9999943`, `AASIST prob diff = 2.47e-8`).
- Real `AudioRecord` (`16 kHz` mono PCM-16) hardware microphone capture flows cleanly into `AegisOnnxEngine` and leaves `0` persisted audio files on internal storage.
- Repeated `N = 10` on-device inference stays thermally bounded (`Thermal Status = 0`, `BAT 30.5–31.3 °C`, `AP 48.1 °C`) and cleanly returns native heap back to baseline (`15,226 KB -> 99,975 KB -> 15,221 KB`) via the single-session LRU cache + `releaseIdleSessions()`.
- Physical audit identified and fixed two concrete Android hardening items (`android:allowBackup="false"` in `AndroidManifest.xml` and `activity ?: appContext` fallback in `AegisPlatformPlugin.kt` KeyStore helpers), re-verified on `SM-A566B`.

Interactive tests requiring live human voices (two consenting speakers, external loudspeaker replay attack, interactive OS permission-deny tap dialogs) were **not** fabricated or auto-simulated as human proof and remain tracked honestly as `NOT TESTED` / `PARTIAL`.

---

## 2. Device & Build Environment Verification

- **Device (`adb devices -l`):** `RKCY5005A2T`, `samsung SM-A566B`, Android `17`, SDK `37`, `arm64-v8a`
- **Storage & Memory:** `/data/user/0` `223G` total (`99G` free), RAM `7,416 MB` total
- **Build Toolchain:** Windows `Flutter 3.41.7` (`Dart 3.11.5`), JDK at `C:\Program Files\Android\Android Studio1\jbr` (`OpenJDK 25.0.4.1`), mapped via temporary `subst X:` to avoid Gradle non-ASCII path issues (`OneDrive\المستندات\AEGIS-X`).
- **APK Packaging Inspection:**
  - Universal debug APK (`app-debug.apk`): `370,751,406` bytes (`353.58 MB`) — contains `arm64-v8a`, `armeabi-v7a`, `x86_64` native libs.
  - ARM64 split debug APK (`app-arm64-v8a-debug.apk`): `193,243,905` bytes (`184.29 MB`) containing `libflutter.so`, `libonnxruntime.so`, `libonnxruntime4j_jni.so`, `libVkLayer_khronos_validation.so`, `assets/models/ecapa_tdnn.onnx` (`83,743,255 B`), `assets/models/aasist.onnx` (`2,180,062 B`), `url_classifier_weights.json` (`1,392 B`), and `url_domain_blocklist.json` (`66,615 B`, `2,001` domains).
  - **Clean Install Note:** An existing `versionCode=2001` non-debuggable release package (`lastUpdateTime=2026-12-02 21:49:44`) blocked `adb install -r` with `INSTALL_FAILED_UPDATE_INCOMPATIBLE` (certificate mismatch). Uninstalled cleanly once to allow debug build + `androidTest` instrumentation signing parity.

---

## 3. Instrumented Physical-Device Results (`SM-A566B - 17`)

Executed `.\gradlew.bat connectedDebugAndroidTest` directly against `RKCY5005A2T`: **`9/9 PASSED`** (`0` failures, `0` skipped, `0` errors in `25.436 s`).

### 3.1 Repeated Inference Latency Benchmark (`N = 10` Warm Runs + Cold Loads)

| Metric | `ecapa_tdnn.onnx` (`79.86 MiB`) | `aasist.onnx` (`2.08 MiB`) | Sequential Dual Swap |
|---|---:|---:|---:|
| Cold load + 1st run | `935.26 ms` | `745.38 ms` (incl. ECAPA eviction) | — |
| Warm Min (`N=10`) | `155.12 ms` | `479.07 ms` | — |
| Warm Median (`N=10`) | `160.09 ms` | `487.90 ms` | `904.59 ms` (combined) |
| Warm p95 (`N=10`) | `175.94 ms` | `559.03 ms` | — |
| Warm Mean (`N=10`) | `162.91 ms` | `508.38 ms` | — |

### 3.2 Memory, Thermal & Battery Telemetry

- **Instrumented Native Heap Progression (`Debug.getNativeHeapAllocatedSize()`):**
  - Baseline: `15,226 KB` (`14.87 MB`)
  - With `ecapa_tdnn` session active: `99,975 KB` (`97.63 MB`)
  - After LRU eviction + `aasist` active: `22,482 KB` (`21.95 MB`)
  - After `releaseIdleSessions()`: `15,221 KB` (`14.86 MB` — returns to baseline with `0` leak)
- **Full Flutter UI Process `dumpsys meminfo com.aegisx.aegis_flutter` (steady idle + active QA screen):**
  - `TOTAL PSS: 521,336 KB` (`Native Heap: 63,792 KB`, `Java Heap: 12,188 KB`, `EGL+GL mtrack: 186,912 KB`)
- **Battery & Thermal (`dumpsys battery` + `dumpsys thermalservice`):**
  - Battery level `95% -> 99%` (USB charging, `4,418 mV`), Battery temp `29.6 °C -> 30.5 °C` (`31.3 °C` under HAL telemetry), `AP 48.1 °C`, `SKIN 36.8 °C`, `Thermal Status: 0` (no throttling).

### 3.3 Hardware Microphone, Failure Isolation & Security Lifecycle

- **Real `AudioRecord` Capture (`AegisAudioRecordE2EInstrumentedTest`):** Captured `32,000` samples (`2.0 s` at `16 kHz` mono), framed `64,044 B` RIFF WAV, `ecapa_tdnn=ENROLLED`, `aasist=GENUINE` (`0.04455`, `rms=0.01777`). (An earlier capture containing sharper ambient room transients at `rms=0.03274` scored `aasist=0.77097 / SPOOF_SUSPECTED`, highlighting real-world ambient transient sensitivity worth tuning with VAD/SNR gating in Phase 10.)
- **Independent Model Failure Isolation:** Corrupting `ecapa_tdnn.onnx` returned `MODEL_UNAVAILABLE` while `aasist.onnx` still succeeded (`SPOOF_SUSPECTED`); corrupting `aasist.onnx` returned `MODEL_UNAVAILABLE` while `ecapa_tdnn.onnx` still enrolled (`ENROLLED`).
- **KeyStore Lifecycle:** Verified `AndroidKeyStore` AES-256-GCM wrapping into `aegis_wrapped_keys`, verified ciphertext opacity, unwrapped & matched `192-D` template (`cos=1.0`), and deleted cleanly from both `SharedPreferences` and `KeyStore`.
- **Edge Inputs:** Verified empty (`0`), `< 400` samples (`UNCERTAIN`), silence (`0.0115`), and clipped `±2.5f` (`0.0721`) inputs execute safely without exceptions.

---

## 4. Defects Identified & Fixes Applied

1. **Security Hardening — `android:allowBackup="false"` (`AndroidManifest.xml`):**
   - *Finding:* Initial `dumpsys package` showed `ALLOW_BACKUP` enabled in `flags=[ DEBUGGABLE HAS_CODE ALLOW_CLEAR_USER_DATA ALLOW_BACKUP KILL_AFTER_RESTORE ]`, leaving wrapped key metadata and prefs eligible for Android backup.
   - *Fix:* Added `android:allowBackup="false"` to `<application>` in [AndroidManifest.xml](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/mobile/aegis_flutter/android/app/src/main/AndroidManifest.xml).
   - *Verification:* Confirmed `ALLOW_BACKUP` absent from `dumpsys package` flags and `ApplicationInfo.FLAG_ALLOW_BACKUP == false` on `SM-A566B`.
2. **Reliability — KeyStore Context Fallback (`AegisPlatformPlugin.kt`):**
   - *Finding:* `storeWrappedKey`, `readWrappedKey`, and `deleteWrappedKey` previously returned early if `activity == null`.
   - *Fix:* Switched to `activity ?: appContext` in [AegisPlatformPlugin.kt](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/mobile/aegis_flutter/android/app/src/main/kotlin/com/aegisx/aegis_flutter/AegisPlatformPlugin.kt).
3. **New Automated Device Test Coverage:** Added [AegisPhase31DeviceValidationInstrumentedTest.kt](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/mobile/aegis_flutter/android/app/src/androidTest/kotlin/com/aegisx/aegis_flutter/AegisPhase31DeviceValidationInstrumentedTest.kt) covering repeated ONNX benchmarking, backup flag, KeyStore lifecycle, failure isolation, edge audio inputs, and storage hygiene.

---

## 5. Live App Runtime, Locale/RTL & Privacy Audit

Triggered live `MainActivity` with QA intent (`aegis_qa_url="https://phishing.test.aegisx.invalid/verify"`, `aegis_qa_locale="ar"`, `aegis_qa_tab=1`):
- `AEGIS_URL`: `model=aegis-url-logreg-v1 rawProb=0.99934 thr=0.675 status=MALICIOUS tier=HIGH_RISK`
- `AEGIS_FUSION`: `evaluateWindow success riskLevel=CRITICAL score=0.99934 action=REQUIRE_STEP_UP_AUTH contributions=1`
- `AEGIS_WHISPER`: `issueVoiceChallenge skipped: backend unreachable or offline (no on-device Whisper ASR model bundled).` (honest `UNAVAILABLE`)
- **Single-sink logcat & file audit (`run-as com.aegisx.aegis_flutter`):** `0` `.wav`/raw audio files present in `app_flutter`, `files`, or `cache`; `shared_prefs` contains only `aegis_ui_prefs.xml` (`170 B`); no raw audio, Base64 blobs, or keys appear in `logcat`.

---

## 6. Remaining Manual Interactive Tests (Honest Scope)

The following require physical human presence and were **not** simulated:
- Spoken enrollment & verification across **two real human voices** into `SM-A566B`.
- Physical **loudspeaker replay attack** played into `SM-A566B` microphone.
- Interactive tapping of Android **OS permission deny / Settings redirect** dialogs.
- Online end-to-end **Arabic conversational voice check** with live FastAPI Whisper `/v1/voice/challenge` reachable.
