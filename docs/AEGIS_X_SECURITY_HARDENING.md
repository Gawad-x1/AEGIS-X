# AEGIS-X — Privacy & Zero-Trust Security Hardening Specification

## 1. Security Controls Currently Active
1. **Contract-Level Secret Rejection**: `SecurityEvent` (`ai_engine/fusion/schemas.py`, `mobile/aegis_flutter/lib/domain/models/security_event.dart`) rejects `raw_audio`, `embedding`, `otp`, `password`, `pin`, `secret`, `api_key`, `private_key`, `access_token`, `refresh_token` in attributes and regex-blocks raw private keys / OTP strings.
2. **Hardware-Backed Key & Template Wrapping**: Android wraps AES keys / ECAPA voice embeddings in `AndroidKeyStore` (`AES/GCM/NoPadding`, `256`-bit); iOS uses Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`).
3. **Log & Query Redaction**: `backend/app/security/redaction.py` redacts backend payloads; `AegisUrlNormalizer.redactSensitiveUri` masks query secrets (`token`, `otp`, `password`, `pin`, `secret`, `auth`, `key`) before mobile logging/display.
4. **Window & Touch Hardening**: Android `FLAG_SECURE` + `filterTouchesWhenObscured = true`; non-exported `AegisVpnService` gated behind `BIND_VPN_SERVICE` + `VpnService.prepare()`; `addDisallowedApplication(packageName)` prevents VPN self-loops.
5. **Strict Secret & Artifact Exclusion**: `.gitignore` excludes `key.properties`, `*.jks`, `.env`, `data/`, `models/`, `*.onnx`, `build/`.

---

## 2. Security Hardening Gaps & Target Phase Controls

| Hardening Control | Current State | Risk Addressed | Planned Phase |
|---|---|---|---|
| **Biometric Application Lock Gate** | Step-up auth exists on voice actions (`BiometricPrompt` / `LocalAuthentication`), not on opening/resuming AEGIS-X or viewing forensic history. | Unauthorized local device access to timeline/settings. | Phase 9 |
| **Encrypted Persistent Local Audit Store** | `timelineEvents` and `protectionEvents` live only in volatile Dart memory (`_eventsById`). | Evidence loss on process kill; unencrypted history risk if plaintext JSON used. | Phase 9 |
| **Tamper-Evident Audit Hash Chain** | Events have UUIDs/timestamps without HMAC/hash chaining. | Silent tampering or deletion of local security history entries. | Phase 9 |
| **Single-Sink Structured Logging** | `MethodChannelNativeBridge.logDiagnostic` logs via both Dart `debugPrint` and Kotlin `Log.*`, doubling lines; debug traces can leak stack metadata. | Duplicate telemetry & log noise in release APKs. | Phase 2 / 9 |
| **Release Build Hardening (`R8`/`ProGuard`)** | `isMinifyEnabled = false`, `isShrinkResources = false` in `app/build.gradle.kts` (`proguard-rules.pro` already keeps ONNX & plugin classes). | Larger DEX footprint / reverse-engineering exposure (requires careful verification with ORT 1.32.0 & AndroidX Biometric). | Phase 11 |
| **Dependency & Vulnerability Auditing** | CI runs `ruff` and `mypy` on Linux; no automated `pip-audit` / dependency CVE check or Flutter `pub outdated --security` gate. | Vulnerable transitive packages. | Phase 10 |
| **Dual `UNKNOWN` URL Risk Calibration Fix** | Offline `UNKNOWN` URLs pass raw logistic logit (e.g. `0.668`) to `LocalRiskFusionRepository`, inflating fusion risk to `HIGH`. | False alarms & alert fatigue on legitimate unverified links. | Phase 2 |
| **Adaptive Threshold Poisoning Guard** | No adaptive risk module yet. | Adversarial/untrusted user feedback must NEVER retrain production weights or lower thresholds below safety floor (`>= 0.65`). | Phase 6 / 9 |
