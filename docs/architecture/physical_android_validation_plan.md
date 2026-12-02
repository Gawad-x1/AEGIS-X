# AEGIS-X — Phase A: Physical Android Handset Validation Plan

**Target Artifact:** `app-release.apk` (`238,155,625` bytes) or `app-arm64-v8a-release.apk` (`135,217,917` bytes)  
**Runtime:** `com.microsoft.onnxruntime:onnxruntime-android:1.32.0` (`16 KB` ELF aligned `0x4000`)

> [!IMPORTANT]
> Emulator verification (`Pixel_10_Pro` AVD, `emulator-5554`) and physical Android device validation are **strictly separated**. Emulator tests use virtual HAL audio buffers and x86_64 CPU emulation and must never be cited as physical handset acoustic, battery, thermal, or ARM64 NPU results.

## 1. Current Environment Separation

| Verification Dimension | Emulator (`Pixel_10_Pro` AVD `sdk_gphone16k_x86_64`) | Physical Android ARM64 Handset |
|---|---|---|
| 16-KB ELF Page Alignment & Launch | **Verified** (`HAS_16KB_COMPAT_DIALOG: False`, cold start `1830 ms`) | Pending physical 16-KB ARM64 device (`AX-1004`) |
| `AudioRecord` 16 kHz PCM16HAL & Buffer Zeroing | **Verified** (virtual HAL stream, `128,000` samples, `Arrays.fill`) | Pending live human speech capture (`AX-1004`) |
| ONNX FP32 Parity & Offline Step-Up UI | **Verified** (`ECAPA cos=0.9999945`, `AASIST diff=2.47e-8`, `137.6 MB` PSS) | Pending ARM64 NEON / QNN / NNAPI profiling (`AX-1107`) |
| `BiometricPrompt` Strong Authenticator | Returns `HARDWARE_UNAVAILABLE` (no virtual fingerprint enrolled) | Verify Class 3 Fingerprint / Face Unlock + `AUTH_REQUIRED` KeyStore |
| Thermal Throttling & Battery Draw | **Not measurable on emulator** | Measure with physical USB unplugged / Batterystats (`AX-1006`) |

## 2. Step-by-Step Physical Handset Execution Protocol

1. **Install Signed ARM64 Release Build**:
   ```powershell
   adb -s <SERIAL> install -r mobile/aegis_flutter/build/app/outputs/flutter-apk/app-arm64-v8a-release.apk
   adb -s <SERIAL> shell am start -W -n com.aegisx.aegis_flutter/.MainActivity
   ```
   Confirm `HAS_16KB_COMPAT_DIALOG == False` on Android 15/16+ devices and record cold-start `TotalTime`.

2. **Microphone Permission, Capture & Interruption Checks**:
   - Tap onboarding consent switch -> `Voice Check` -> `Grant Foreground Microphone Permission` -> deny once (confirm graceful error) -> grant `RECORD_AUDIO`.
   - Record 4–6 seconds of spoken audio (`AudioRecord`, `16000 Hz`, mono, `ENCODING_PCM_16BIT`); check quiet room (`~25 dB SNR`) vs ambient noise (`~55 dB SNR`).
   - Trigger incoming VoIP/cellular call or press Power/Home mid-recording; inspect `adb logcat` to verify `cleanupActiveCapture()` stops & releases `AudioRecord` with no stuck mic indicator (`Privacy Dashboard`).
   - Revoke `RECORD_AUDIO` in Android Settings and tap record; verify clean `PERMISSION_REQUIRED` handling.

3. **Keystore Encryption, Inference & Biometric Step-Up**:
   - Run **Stop & Enroll** (`ecapa_tdnn.onnx` wraps 192-D template under AES-256-GCM in `AndroidKeyStore`).
   - Verify same speaker (`MATCH`), a second consenting speaker (`NON_MATCH` / `UNCERTAIN`), and loudspeaker replay of speaker 1 (`AASIST` spoof behavior + offline `stepUpRequired=true`).
   - Tap **Complete OS Biometric Step-Up** and confirm hardware fingerprint/face prompt returns `APPROVED`.

4. **Deletion Verification**:
   - Tap **Delete Voice Profile & Local Data** -> repeat **Verify On-Device (ONNX)** -> verify `ecapa_tdnn` reports `UNCERTAIN` with `Similarity` absent (`local_ecapa_template` deleted from `AndroidKeyStore` and `SharedPreferences`).

5. **CPU, Memory, Battery & Thermal Profiling**:
   ```powershell
   adb -s <SERIAL> shell dumpsys meminfo com.aegisx.aegis_flutter
   adb -s <SERIAL> shell dumpsys cpuinfo | Select-String aegis
   adb -s <SERIAL> shell dumpsys thermalservice
   adb -s <SERIAL> shell dumpsys batterystats --reset
   # Run 20 sequential Voice Check iterations (enroll + verify), then collect:
   adb -s <SERIAL> shell dumpsys batterystats com.aegisx.aegis_flutter
   ```
   Verify PSS stays bounded (`< 200 MB` post-release), thermal status remains `NONE`/`LIGHT`, and no background mic wakeups remain when idle.
