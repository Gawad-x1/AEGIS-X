# AEGIS-X — Phase 3: Platform Capabilities & Constraints (`Android` / `iOS` / `Backend`)

**Date:** 2026-12-03

---

## 1. Platform Capability Matrix (Truthful OS & Build Status)

| Capability | Python Backend / Core | Android Native (`Kotlin` + `Flutter`) | iOS (`Swift` + `Flutter`) |
|---|---|---|---|
| **Foreground Microphone Capture (`16 kHz` PCM)** | Accepts client WAV/PCM over TLS (`CONSENT_REQUIRED` gate) | **Implemented** (`AudioRecord` foreground-only + live RMS `EventChannel` + buffer zeroing in [AegisPlatformPlugin.kt](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/mobile/aegis_flutter/android/app/src/main/kotlin/com/aegisx/aegis_flutter/AegisPlatformPlugin.kt)) | **Not Implemented** (`AVAudioEngine` mic bridge absent in [AegisPlatformPlugin.swift](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/mobile/aegis_flutter/ios/Runner/AegisPlatformPlugin.swift); falls back to `UnavailableNativePlatformBridge`) |
| **Audio File (WAV PCM-16) Selection & Quality Analysis** | **Implemented** (`AudioDecoderAdapter` + `CanonicalAudioPreprocessor` + `AudioQualityAnalyzer`) | **Implemented** in pure Dart (`Isolate.run` WAV parser + frame quality analyzer in [audio_quality_analyzer.dart](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/mobile/aegis_flutter/lib/data/audio_quality_analyzer.dart)) | **Implemented** in pure Dart for WAV bytes; Xcode native runtime untested on Windows |
| **ECAPA-TDNN Speaker Verification** | **Implemented** (`PyTorch` & `ONNX Runtime`) | **Implemented** (`AegisOnnxEngine.kt`, `ecapa_tdnn.onnx`, sequential eviction) | **Honest `MODEL_UNAVAILABLE`** (ONNX Runtime iOS pod & `.onnx` bundle not integrated) |
| **AASIST Deepfake Detection** | **Implemented** (`PyTorch` & `ONNX Runtime`) | **Implemented** (`AegisOnnxEngine.kt`, `aasist.onnx`, sequential eviction) | **Honest `MODEL_UNAVAILABLE`** |
| **Whisper ASR Speech Transcription** | **Implemented (Optional)** (`WhisperTransformersAsrEngine`, `en`/`ar`/`ar-eg`/`auto`) | **Offline Unavailable (`UNAVAILABLE`)** — requires consent-gated backend/cloud (`whisper-tiny` INT8 mobile asset deferred pending real audio & SM-A566B perf test) | **Offline Unavailable (`UNAVAILABLE`)** |
| **Arabic / Egyptian Arabic Scam Language Indicators** | **Implemented** (`ArabicScamIndicatorAnalyzer`) | **Implemented** (`PureDartArabicScamAnalyzer` + localized `VoiceSecurityScreen` card) | **Implemented** in pure Dart UI; Xcode build untested on Windows |
| **Secure Voice Template Storage** | AES-GCM (`EncryptedTemplateStore` + `InMemoryKeyProvider` / configurable KMS) | **Implemented** (`AndroidKeyStore` AES-256-GCM master key wrapping in [AegisPlatformPlugin.kt](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/mobile/aegis_flutter/android/app/src/main/kotlin/com/aegisx/aegis_flutter/AegisPlatformPlugin.kt)) | **Implemented in Swift** (`Keychain` `SecItem` storage in `AegisPlatformPlugin.swift`, Xcode build untested on Windows) |
| **OS Biometric Step-Up (Independent of Voice)** | N/A | **Implemented** (`BiometricPrompt`, Class 3 + Device Credential, emits `USER_STEP_UP`) | **Implemented in Swift** (`LocalAuthentication`, Xcode build untested on Windows) |
| **Background / Cellular Call Audio Interception** | N/A (Zero covert capture) | **Unavailable / Prohibited** (Android blocks ordinary third-party cellular call audio & covert background recording; strictly foreground consented mic capture only) | **Unavailable / Prohibited** (iOS sandboxing prohibits third-party call audio capture) |

---

## 2. Explicitly Separated Capabilities

- **Biometric Authentication vs. Speaker Verification:** `BiometricPrompt` (`USER_STEP_UP`) proves local OS user presence via device hardware keystore/biometrics; `ECAPA-TDNN` (`SPEAKER_VERIFICATION`) compares voice timbre similarity; neither substitutes for the other, and neither clears `AASIST` anti-spoof warnings.
- **UI Thread Responsiveness:** Heavy WAV parsing (`parseWavBytesInIsolate`) uses Dart `Isolate.run`, and Android ONNX (`inferenceExecutor`) + audio capture (`captureExecutor`) execute off the Android UI main thread.
- **macOS / Xcode Constraint:** On Windows hosts without macOS/Xcode, iOS Swift code in `mobile/aegis_flutter/ios/Runner/AegisPlatformPlugin.swift` cannot be compiled or executed; no iOS build verification is claimed.
