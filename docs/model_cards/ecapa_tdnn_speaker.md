# Model Card — ECAPA-TDNN Speaker Identity Verification (`AX-301`)

## 1. Model Identity & Provenance

| Field | Value |
|---|---|
| Model Name | ECAPA-TDNN (Emphasized Channel Attention, Propagation and Aggregation in TDNN) |
| Reference Paper | Desplanques et al., Interspeech 2020 ([arXiv:2005.07143](https://arxiv.org/abs/2005.07143)) |
| Primary Upstream Pretrained Source (Target) | `speechbrain/spkrec-ecapa-voxceleb` (SpeechBrain / Hugging Face Hub) |
| Upstream License | Apache License 2.0 |
| Upstream Training Data | VoxCeleb1 + VoxCeleb2 development partitions (verify dataset terms before local training/eval) |
| Local Architecture Implementation | `ai_engine/audio/speaker_verification/speechbrain_ecapa.py` (`SpeechBrainECAPATDNN`, C=1024, 192-D) & `ecapa_tdnn.py` (`ECAPATDNN`, C=512, 192-D) |
| Verified Checkpoint SHA-256 | `0575cb64845e6b9a10db9bcb74d5ac32b326b8dc90352671d345e2ee3d0126a2` (`models/ecapa_tdnn/embedding_model.ckpt`) |
| Input Contract | Mono `float32` waveform at `16,000 Hz`, extracted to 80-bin `log10`-Mel filterbanks with sentence mean subtraction (`std_norm=False`) |
| Output Contract | 192-dimensional L2-normalized speaker embedding (`float32`), cosine similarity score |
| Checkpoint Bundling Policy | **Weights are gitignored (`models/`).** Missing or SHA-256-mismatched checkpoints return `MODEL_UNAVAILABLE`. |

## 2. Intended Use & Scope

- **Intended Use:** Verify whether a user-consented foreground recording matches an encrypted biometric voice template previously enrolled by the same user.
- **Out-of-Scope / Prohibited Uses:**
  - Not a liveness or anti-spoofing detector (voice cloning/TTS can achieve high cosine similarity against an enrolled speaker).
  - Must never be used as the sole factor to authorize high-value financial transactions (`AX-506`, `AX-809`).
  - Must not be run covertly or on background/other-app call audio.

## 3. Calibration & Evaluation Metrics

- Acceptance thresholds (`MATCH` / `UNCERTAIN` / `NON_MATCH`) must be calibrated on a speaker-disjoint held-out validation set (`AX-306`) and stored with `calibration_id` and `dataset_protocol`.
- Pre-dataset baseline metrics: **TBD** (do not fabricate EER/FAR/FRR numbers prior to running `research/evaluation/speaker_eval.py` on authorized corpora).

## 4. Known Limitations

- Sensitivity to severe channel mismatch, background noise (`LOW_SNR`), clipping, and very short utterances (`< 1.0s`).
- Performance degrades across languages, microphones, and codecs not represented in the calibration/training distribution.
- High speaker similarity does not rule out synthetic speech (`AASIST` must evaluate independently).
