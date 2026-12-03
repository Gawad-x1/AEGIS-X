# AEGIS-X Phase 3.1 Physical Android Device QA Checklist (`SM-A566B` / `RKCY5005A2T`)

Status Legend:
- **PASS**: Verified on physical `SM-A566B` (`RKCY5005A2T`, Android 17, API 37) via automated instrumented test, ADB runtime audit, or regression command.
- **PARTIAL**: Preconditions/fallback paths verified automatically, interactive human UI tap steps not executed.
- **NOT TESTED**: Requires live multi-person speech, physical loudspeaker replay, or manual interactive UI tapping not executed in automated session.

| Check ID | Category | Scenario | Status | Verified Evidence |
|---|---|---|---|---|
| P31-01 | Device & Toolchain | `adb devices -l`, Android version, ABI, storage, battery/thermal baseline | **PASS** | `RKCY5005A2T`, `SM-A566B`, Android `17` (SDK `37`), `arm64-v8a`, `99G` free, `7,416 MB` RAM |
| P31-02 | Packaging | Debug APK & `arm64-v8a` split build + ONNX/URL asset inspection | **PASS** | `ecapa_tdnn.onnx` (`79.86 MiB`), `aasist.onnx` (`2.08 MiB`), `url_classifier_weights.json`, `url_domain_blocklist.json` (`2,001` domains), ORT `1.32.0` `.so` verified |
| P31-03 | Install & Launch | Clean APK install, `MainActivity` launch, zero fatal startup exceptions | **PASS** | Installed via ADB after signature-mismatch cleanup (`versionCode=2001` release -> debug); launched `MainActivity` cleanly |
| P31-04 | ONNX Parity | Real `arm64-v8a` CPU parity vs Python PyTorch references | **PASS** | `ECAPA_RICH_192D_COS_SIM=0.9999943`, `AASIST PROB_DIFF=2.47e-8`, `FBANK_MAX_DIFF=3.43e-5` (`AegisOnnxEngineInstrumentedTest`) |
| P31-05 | Hardware Mic | Real `AudioRecord` (`16 kHz` mono PCM-16) capture + ONNX pipeline | **PASS** | `32,000` samples (`2.0s`), `wavBytes=64044`, `ecapa=ENROLLED`, `aasist=GENUINE` (`0.04455`) (`AegisAudioRecordE2EInstrumentedTest`) |
| P31-06 | Perf & Memory | Repeated `N=10` warm latency, cold loads, swap overhead, PSS/Native heap & thermal | **PASS** | `ecapa` med `160.09 ms` / p95 `175.94 ms`; `aasist` med `487.90 ms` / p95 `559.03 ms`; native heap returns `99,975 KB` -> `15,221 KB`; Thermal Status `0` |
| P31-07 | Failure Isolation | Independent `ecapa` vs `aasist` model corruption & edge inputs (`empty`, `<400`, silence, clipped) | **PASS** | Corrupt `ecapa` -> `MODEL_UNAVAILABLE` while `aasist` succeeds (`SPOOF_SUSPECTED`); vice versa (`AegisPhase31DeviceValidationInstrumentedTest`) |
| P31-08 | KeyStore Lifecycle | `AndroidKeyStore` AES-256-GCM wrap, unwrap reload match/non-match, secure delete | **PASS** | Ciphertext verified non-plaintext, reload `cos=1.0`, `deletedVerified=true` |
| P31-09 | Privacy & Backup | `android:allowBackup="false"`, zero persisted `.wav`/`.pcm`, zero secret/audio leaks in `logcat` | **PASS** | `ALLOW_BACKUP` removed from `dumpsys package` flags; `allowBackupEnabled=false`; `leftoverAudioFiles=0` |
| P31-10 | Whisper Capability | Offline Whisper ASR status reported honestly as `UNAVAILABLE` (not mocked) | **PASS** | Verified in live `AEGIS_WHISPER` logcat on `SM-A566B` during Arabic QA intent |
| P31-11 | QA Intent & Arabic RTL | `aegis_qa_url`, `locale=ar`, `tab=1` URL classification + Fusion `CRITICAL` alert | **PASS** | `rawProb=0.99934`, `fusion_risk_level=CRITICAL`, `REQUIRE_STEP_UP_AUTH` (`AEGIS_QA`/`AEGIS_URL`/`AEGIS_FUSION`) |
| P31-12 | Permission UX | Interactive OS `RECORD_AUDIO` deny & permanently-denied Settings redirect dialog | **PARTIAL** | Initial `RECORD_AUDIO: granted=false` verified in `dumpsys package`; manual UI deny/re-prompt dialog taps not run |
| P31-13 | Human Voice Enrollment | Live human speaker speaking Arabic/English enrollment & different live human speaker | **NOT TESTED** | Requires two human speakers reading live prompts into physical `SM-A566B` microphone |
| P31-14 | Physical Replay Attack | Live speech played through external speaker into `SM-A566B` mic | **NOT TESTED** | Requires physical external speaker + human operator |
| P31-15 | Spoken Arabic Scam | Spoken/live mic transcript with online Whisper challenge server | **NOT TESTED** | Backend offline in standalone device validation; unit/widget tests cover `ArabicScamIndicatorAnalyzer` |
