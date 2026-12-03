# AEGIS-X — Phase 3: Audio & Voice Security Architecture (`ADV-P03`)

**Date:** 2026-12-03  
**Architecture Invariants:** Canonical Schema `v1.0.0`, Event-Driven Core (`AegisEventBus`), Sequence-Independent Fusion, Privacy-by-Design

---

## 1. Architectural Separation of Analytical Branches

Phase 3 keeps every audio security question isolated behind typed contracts ([contracts.py](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/ai_engine/contracts.py)) so failure or uncertainty in one module never disables protection from another:

1. **Canonical Preprocessing & Signal Quality Gate ([decoder.py](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/ai_engine/audio/preprocessing/decoder.py), [preprocessor.py](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/ai_engine/audio/preprocessing/preprocessor.py), [quality.py](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/ai_engine/audio/preprocessing/quality.py)):**
   - Normalizes supported containers (WAV, PCM, torchaudio fallback) into 16 kHz mono `float32` tensors with DC offset removal and strict malformed/corrupt rejection (`AudioContractError`).
   - Computes duration, sample rate, channels, active/background frame SNR (returns `None` instead of fabricating SNR when quiet pauses are absent), clipping ratio, frame-level `silence_ratio`, `QualityStatus`, and `insufficient_quality_reasons`.
   - Emits canonical `EventType.AUDIO_QUALITY` events via `AudioQualityAnalyzer.to_security_event`.
   - Mobile Dart equivalent in [audio_quality_analyzer.dart](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/mobile/aegis_flutter/lib/data/audio_quality_analyzer.dart) includes strict PCM-16 RIFF/WAVE decoding & background `Isolate.run` support.

2. **Speaker Identity Verification (`ECAPA-TDNN`) ([verifier.py](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/ai_engine/audio/speaker_verification/verifier.py), [enrollment.py](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/ai_engine/audio/speaker_verification/enrollment.py)):**
   - Answers solely: *"Does this voice resemble the enrolled speaker?"*
   - Explicit verification states surfaced in `SpeakerVerificationResult.speaker_state` while keeping `EventStatus` `v1.0.0` compatible: `MATCH`, `NO_MATCH` (`EventStatus.NON_MATCH`), `UNCERTAIN`, `INSUFFICIENT_AUDIO`, `MODEL_UNAVAILABLE`, `ENROLLMENT_REQUIRED` (missing or outdated template version).
   - Weak/noisy recordings return `INSUFFICIENT_AUDIO` rather than `NO_MATCH`. Duration-scaled `calibrated_confidence` penalizes very short utterances.
   - Consented multi-utterance enrollment (`VoiceEnrollmentWorkflow`) validates consent timestamp, quality, session/phrase diversity, stores encrypted `192-D` embeddings (`EncryptedTemplateStore` / `AndroidKeyStore` / iOS `Keychain`), never retains raw audio, and supports deletion.

3. **Audio Deepfake & Spoofing Detection (`AASIST` / `RawNet2`) ([detector.py](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/ai_engine/audio/anti_spoofing/detector.py), [replay_adapter.py](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/ai_engine/audio/anti_spoofing/replay_adapter.py), [onnx_runtime.py](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/ai_engine/audio/onnx_runtime.py)):**
   - Answers solely: *"Does this audio exhibit characteristics of synthetic or spoofed speech?"* Never merged into a single score with identity similarity.
   - Verifies SHA-256 checkpoint provenance, guards against non-finite (`NaN`/`Inf`) or malformed logits (`INVALID_MODEL_OUTPUT` -> `UNCERTAIN`), widens uncertainty band on degraded audio, and exposes lazy thread-safe ONNX Runtime inference (`OnnxSpeakerEmbedder`, `OnnxAntiSpoofDetector`).
   - Acoustic high-band replay telemetry (`ExperimentalReplayAnalyzer`) remains strictly separated and labeled `UNVALIDATED_EXPERIMENTAL` until real replay corpora are benchmarked.

4. **Arabic & Egyptian Arabic Speech & Scam Indicators ([challenge.py](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/ai_engine/audio/liveness/challenge.py), [matcher.py](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/ai_engine/audio/liveness/matcher.py), [asr.py](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/ai_engine/audio/liveness/asr.py), [scam_indicators.py](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/ai_engine/audio/arabic/scam_indicators.py), [arabic_scam_analyzer.dart](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/mobile/aegis_flutter/lib/data/arabic_scam_analyzer.dart)):**
   - Challenge generator supports `en`, `ar` (MSA), and `ar-eg` (Egyptian Arabic). `normalize_egyptian_arabic` accounts for phonological shifts (`ث->ت`, `ذ->د`, `ظ->ز`, hamza forms, number synonyms) and Arabic-English code switching.
   - `WhisperTransformersAsrEngine` handles `en`, `ar`, `ar-eg`, and `auto` mode cleanly while remaining optional for speaker/spoof branches.
   - Conservative rule-based linguistic scam indicator analyzer detects all 8 vishing risk categories (urgent transfer, OTP solicitation, password/PIN request, account freeze lure, authority impersonation, remote-access RAT pressure, security-disable request, threat/urgency) using context co-occurrence (including Egyptian clitic forms like `ابعتلي` / `حوللي`) and strictly ignores isolated ordinary mentions of banks, money, or OTP. Raw numeric codes are redacted (`[REDACTED_NUM]`).

5. **Voice Impersonation Orchestration & EventBus Flow ([voice_security_engine.py](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/ai_engine/audio/voice_security_engine.py), [aegis_app_state.dart](file:///c:/Users/Ahmad/OneDrive/%D8%A7%D9%84%D9%85%D8%B3%D8%AA%D9%86%D8%AF%D8%A7%D8%AA/AEGIS-X/mobile/aegis_flutter/lib/application/aegis_app_state.dart)):**
   - Distinguishes `POTENTIAL_SPOOFING`, `SPEAKER_IDENTITY_MISMATCH`, `SUSPICIOUS_CONVERSATIONAL_LANGUAGE`, `LOW_QUALITY_AUDIO`, `MISSING_ENROLLMENT`, `MODEL_UNAVAILABLE`, `INSUFFICIENT_EVIDENCE`, `DIFFERENT_GENUINE_SPEAKER`, `GENUINE_ENROLLED_VERIFIED`, and `UNCERTAIN`.
   - Publishes canonical `v1.0.0` events (`AUDIO_QUALITY`, `SPEAKER_VERIFICATION`, `AUDIO_ANTI_SPOOF`, `CHALLENGE_LIVENESS`, plus `USER_STEP_UP` [`sub_event=VOICE_ENROLLMENT`] and `SYSTEM_DIAGNOSTIC` [`sub_event=SCAM_LANGUAGE_INDICATOR`]) onto `AegisEventBus`, triggering immediate independent `AlertManager` notifications and feeding sequence-independent `BaselineFusionEngine` / `LocalRiskFusionRepository`.

---

## 2. Privacy & Performance Controls

- **Zero Default Raw Audio / Embedding Retention:** Audio byte buffers are scoped strictly to decoding/inference and cleared/zeroed in Kotlin (`Arrays.fill`) and Python (`samples.clear()` / `del audio_bytes`); only AES-GCM encrypted templates (`AndroidKeyStore` / `Keychain` / `EncryptedTemplateStore`) persist until user-triggered deletion.
- **No Secret Transcripts in Events:** `ArabicScamIndicatorAnalyzer` & `PureDartArabicScamAnalyzer` never place raw full transcripts or numeric OTP codes inside `SecurityEvent.evidence_reference` or `attributes`.
- **Resource Management:** Android `AegisOnnxEngine.kt` evicts prior `OrtSession` before loading the next model (ECAPA ~79.86 MB and AASIST ~2.08 MB are never resident concurrently); Python `LazyOnnxSessionHolder` caps threads (`intra_op_num_threads=2`), loads lazily, and exposes `.release()`; Flutter WAV decoding & quality checks support `Isolate.run` execution.
