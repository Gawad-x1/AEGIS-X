# AEGIS-X Phase 3.2 Automated Audio Security Validation Report

**Date:** 2026-12-03  
**Device:** Samsung `SM-A566B` (`RKCY5005A2T`, Android `17` / API `37`, `arm64-v8a`)  
**Verdict:** **`READY_FOR_MANUAL_VALIDATION`**

> [!IMPORTANT]
> **`READY_FOR_MANUAL_VALIDATION`** confirms that all safe non-interactive automated validations passed across host, Flutter, Python ONNX, and real `SM-A566B` hardware. It explicitly **does NOT** mean real-world two-speaker accuracy or physical loudspeaker replay resistance has been proven, because `VoxCeleb1`/`ASVspoof` datasets remain absent locally and interactive human speech tests (`A–H`) await user execution.

---

## Executive Remediation Found During Phase 3.2

- **Enrollment Restart Restoration Fix ([aegis_app_state.dart](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/mobile/aegis_flutter/lib/application/aegis_app_state.dart#L211-L250)):**  
  Audit revealed that while `AegisPlatformPlugin.kt` wrapped and persisted `local_ecapa_template` inside `AndroidKeyStore`, `AegisAppState` did not check for `local_ecapa_template` during startup (`loadSavedPreferences()` / `refreshDiagnostics()`), causing `enrolledProfile` in the Flutter UI to reset to `null` after reopening the app. Added `restorePersistedEnrollment()` (verifying existence cleanly without retaining plaintext template bytes in memory), automatically verified in Flutter Phase 3.2 automation.

---

## 1. HOST AUTOMATED TESTS

| Check | Command | Sample / Case Count | Outcome | Status |
|---|---|---|---|---|
| **Host N=30 ONNX Benchmark (`HOST_ONLY`)** | `C:\Python314\python.exe -m research.evaluation.phase3_2_automated_suite` | `30` warm runs/model | **ECAPA:** cold `12694.47 ms`, med `91.581 ms`, p95 `95.472 ms`, mean `92.001 ms`<br>**AASIST:** cold `362.79 ms`, med `186.606 ms`, p95 `195.894 ms`, mean `187.354 ms` | **PASS** |
| **Phase 3.2 Python Validation Suite** | `C:\Python314\python.exe -m pytest -v tests/integration/test_phase3_2_automated_audio_validation.py` | `3` integration tests | Consent/quality/restart/replace/delete enrollment, ONNX edge/failure isolation, Whisper `UNAVAILABLE`, 10-case Arabic matrix, 6-perm `(Audio,URL,Platform)` fusion | **PASS** |
| **Phase 3.2 Flutter Validation Suite** | `C:\dev\flutter\bin\flutter.bat test --no-pub --suppress-analytics -r expanded test/audio/phase3_2_automated_validation_test.dart` | `4` test cases | Enrollment restart restoration, `MIC_DENIED` / `MIC_UNAVAILABLE` / interrupted capture recovery, Arabic redaction + AASIST failure isolation, 6-perm fusion invariance | **PASS** |
| **Full Flutter Static Analysis & Unit/Widget Suite** | `flutter analyze` / `flutter test --no-pub --suppress-analytics -r expanded` | Full suite (`35` tests after adding P3.2) | Pending final post-doc regression run below | *(Executed in Section 6)* |
| **Full Python Suite & Gradle JVM Unit Tests** | `pytest -v --tb=short` / `.\gradlew.bat testDebugUnitTest --offline --no-daemon` | Full suite (`120` pytest + `2` Gradle unit) | Pending final post-doc regression run below | *(Executed in Section 6)* |

---

## 2. ANDROID PHYSICAL AUTOMATED TESTS (`SM-A566B` / `RKCY5005A2T`)

*Execution Note (Preserving App & Data):* To avoid AGP `connectedDebugAndroidTest` auto-uninstalling `com.aegisx.aegis_flutter` (violating Section 3 `"Do not uninstall the existing application or clear its data"`), `app-debug.apk` and `app-debug-androidTest.apk` were upgraded in-place via `adb install -r` and all tests ran directly on `SM-A566B` via `adb shell am instrument -w -r com.aegisx.aegis_flutter.test/androidx.test.runner.AndroidJUnitRunner`.

| Check | Scope / Target | Observed Evidence | Status |
|---|---|---|---|
| **All 13 Instrumented Tests In-Place** | `AegisAudioRecordE2E`, `AegisIntentAndVpn`, `AegisOnnxEngine`, `AegisPhase31DeviceValidation`, `AegisPhase32DeviceAutomation` | `OK (13 tests)` in `62.561 s`, `0` failures, `0` crashes, `0` ANRs | **PASS** |
| **SM-A566B N=30 Warm Benchmark (`arm64-v8a` CPU)** | [AegisPhase32DeviceAutomationTest.kt](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/mobile/aegis_flutter/android/app/src/androidTest/kotlin/com/aegisx/aegis_flutter/AegisPhase32DeviceAutomationTest.kt) | **ECAPA (`79.86 MiB`):** cold `925.28 ms`, min `153.48 ms`, med `177.02 ms`, p95 `247.67 ms`, max `258.18 ms`, mean `188.20 ms`<br>**AASIST (`2.08 MiB`):** cold `755.11 ms`, min `468.29 ms`, med `529.72 ms`, p95 `740.79 ms`, max `928.07 ms`, mean `557.17 ms`<br>Sequential swap: `1279.15 ms`; Native heap: `15,308 KB -> 100,026 KB (ECAPA) -> 22,546 KB (AASIST) -> 15,271 KB (released)` | **PASS** |
| **Test-Namespace Enrollment Lifecycle** | `aegis_p32_test_wrapped_keys` + KeyStore alias `aegis_master_p32_test_template` | Missing enrollment -> `UNCERTAIN`; Enroll -> AES-256-GCM wrap -> fresh `AegisOnnxEngine` restore (`verifyAA=1.0`, `verifyBA=0.6818`) -> replace (`verifyBB=1.0`) -> delete (`deletedVerified=true`); production `aegis_ui_prefs.xml` untouched | **PASS** |
| **Hardware `AudioRecord` Cancel & Recovery** | Real `16 kHz` mono PCM-16 `AudioRecord` | Early cancel cycle (`firstRead=1600`) -> clean stop/release -> immediate 2nd acquisition (`secondRead=1600`), invalid rate `-1` safe (`-2`), `leftovers=0` audio files | **PASS** |
| **ADB Permission Grant/Revoke & Lifecycle** | `pm grant` -> `MainActivity` -> `KEYCODE_HOME` -> `am kill` -> relaunch -> `pm revoke` | Clean restart `pid 10659 -> pid 10815`, `0` `FATAL EXCEPTION`/`ANR`, `RECORD_AUDIO` restored to `granted=false`, `run-as ls` shows `0` raw WAVs | **PASS** |
| **Manifest & Sandbox Security Audit** | `dumpsys package` & `run-as com.aegisx.aegis_flutter ls -la` | `ALLOW_BACKUP` absent (`allowBackupEnabled=false`), `0` raw audio/WAV files in `files`/`cache`, zero secrets/embeddings in `logcat` | **PASS** |

---

## 3. SYNTHETIC AUDIO TESTS *(Non-Corpus Pipeline Verification)*

- **Enrollment Edge Cases (`PASS`):** Consent denied (`CONSENT_REQUIRED`), silence/short/clipped rejection (`INSUFFICIENT_QUALITY_SAMPLES`), corrupt WAV rejection (`AudioContractError`), stereo `48 kHz` downmix/resample -> `16 kHz` mono (`ENROLLED`), repeated/replaced templates, missing state after deletion.
- **Software Waveform Replay-Resilience Harness — `SYNTHETIC_SOFTWARE_WAVEFORM_TRANSFORM_NOT_PHYSICAL_REPLAY` (`PASS`):**
  - *Host ONNX (`phase3_2_test_metrics.json`):* original (`1.0` / `0.9988 SPOOF`), repeated (`1.0` / `0.9988`), +120ms time-shift (`0.8340` / `0.9819`), `0.25x` scale (`0.9675` / `0.9980`), `8k->16k` resample (`0.9808` / `0.9988`), added noise `std=0.05` (`0.7327` / `0.9849`), PCM-8 roundtrip (`0.9116` / `0.9983`).
  - *SM-A566B ONNX (`AEGIS_P32_REPLAY_SW`):* original (`1.0` / `1.0`), repeated (`1.0` / `1.0`), +120ms shift (`0.7962` / `0.9998`), `0.25x` scale (`0.9615` / `1.0`), `8k->16k` (`0.5375` / `1.0`), noise (`0.2408` / `0.9995`).
  - *Limitation:* Software transforms confirm numerical sensitivity/stability ONLY and do **not** establish acoustic resistance against physical external speaker playback.
- **Arabic / Egyptian Arabic / Mixed Scam Matrix (`PASS` with documented conservative boundary):** `10` deterministic host cases + `7` Dart cases -> **`0` false positives** on ordinary banking/OTP questions; `9/10` host match (`1` conservative false negative on `eg_bank_impersonation` `"أنا بكلمك من البنك الأهلي وخدمة العملاء محتاجة تأكيد بيانات البطاقة 12345678"` because current rule requires explicit adjacent `"خدمه عملاء البنك"` phrasing, preserved to avoid inflating false positives). Digit sequences redacted cleanly before EventBus emission; Whisper offline state confirmed `UNAVAILABLE`.

---

## 4. REAL DATASET TESTS

| Dataset | Expected Target | Path Checked | Status |
|---|---|---|---|
| **VoxCeleb1 (`O`, `E`, `H`)** | Real two-speaker EER, FAR, FRR, ROC-AUC, confusion matrix | `C:\datasets\voxceleb1` | **BLOCKED** (`BLOCKED_DATASET_UNAVAILABLE`) |
| **ASVspoof 2019 LA / 2021 DF** | Real TTS/VC & physical spoof generalization | `C:\datasets\asvspoof2019_la` | **BLOCKED** (`BLOCKED_DATASET_UNAVAILABLE`) |
| **Real Consented Human Speech Corpus** | Real microphone EN / MSA / Egyptian AR speech verification | `tests/fixtures/audio/real` | **BLOCKED** (`BLOCKED_DATASET_UNAVAILABLE`) |

---

## 5. MANUAL TESTS NOT YET EXECUTED (`MANUAL_REQUIRED`)

Tracked in full detail inside [PHASE_3_2_MANUAL_TEST_CHECKLIST.md](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/docs/PHASE_3_2_MANUAL_TEST_CHECKLIST.md):
- **A (`MANUAL_REQUIRED`):** Real spoken enrollment with user's voice.
- **B (`MANUAL_REQUIRED`):** App force-stop & reopen confirming interactive UI template restoration.
- **C (`MANUAL_REQUIRED`):** Live spoken same-speaker verification in UI.
- **D (`MANUAL_REQUIRED`):** Consenting second human speaker comparison.
- **E (`MANUAL_REQUIRED`):** Physical external loudspeaker replay attack into `SM-A566B` mic.
- **F (`MANUAL_REQUIRED`):** Interactive Android Settings & OS dialog permission denial/restore flow.
- **G (`MANUAL_REQUIRED`):** Live spoken Arabic & Egyptian Arabic microphone utterances.
- **H (`MANUAL_REQUIRED`):** Real-world call / lock-screen / app-switch interruptions while recording.

---

## 6. Post-Report Regression Summary

Verified cleanly after all Phase 3.2 edits ([reports/phase3_2_automated_validation.json](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/reports/phase3_2_automated_validation.json), [reports/phase3_2_test_metrics.json](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/reports/phase3_2_test_metrics.json)); exact final command results appended in session verification output.
