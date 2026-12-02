# Model Card — AASIST & RawNet2 Audio Anti-Spoofing (`AX-403` / `AX-405`)

## 1. Model Identity & Provenance

| Field | AASIST (Primary) | RawNet2 (Research Baseline) |
|---|---|---|
| Architecture | Audio Anti-Spoofing using Integrated Spectro-Temporal Graph Attention Networks | End-to-end RawNet2 with SincConv + FMS ResBlocks + GRU |
| Reference Paper | Jung et al., ICASSP 2022 ([IEEE 9747766](https://ieeexplore.ieee.org/document/9747766/)) | Tak et al., ICASSP 2021 |
| Upstream Reference | `clovaai/aasist` (MIT License) | `clovaai/aasist` / ASVspoof 2021 RawNet2 baseline (MIT License) |
| Local Implementation | `ai_engine/audio/anti_spoofing/aasist_upstream.py` (`UpstreamAASISTModel`) & `aasist.py` | `ai_engine/audio/anti_spoofing/rawnet2.py` |
| Verified Checkpoint SHA-256 | `51d2d9cf0738172f61e2a384ec50a54a55363240f67c971ed55a92435bc1a1c0` (`models/aasist/AASIST.pth`) | N/A |
| Input Contract | Mono `float32` waveform at `16,000 Hz`, fixed window (`64,600` samples = `4.0375s`) | Identical (`64,600` samples at `16,000 Hz`) |
| Output Contract | 2 logits reordered `[bonafide, spoof]` -> calibrated `spoof_score` in `[0.0, 1.0]` | Identical |
| Checkpoint Policy | **Weights are gitignored (`models/`).** Missing or SHA-256-mismatched checkpoints return `MODEL_UNAVAILABLE`. | Identical |

## 2. Intended Use & Safety Separation

- **Intended Use:** Estimate whether an interactive speech recording exhibits artifacts associated with synthetic speech (TTS / voice conversion) or presentation attacks covered by the model's training distribution.
- **Separation of Concerns:**
  - Anti-spoofing is evaluated **independently** of ECAPA-TDNN speaker identity verification (`AX-307`).
  - Replay-specific analysis (`AX-407`) is kept separate and marked `UNVALIDATED_EXPERIMENTAL` unless backed by a validated replay corpus/model.
  - In cross-modal fusion (`AX-106`), high speaker similarity must never suppress a strong spoof warning.

## 3. Evaluation Metrics & Limitations

- Primary metrics: **EER**, **APCER** (per attack category and worst-case), **BPCER**, and **ACER** (`AX-409`).
- Pre-dataset benchmark figures: **TBD** (reported only from actual predictions on authorized datasets).
- **Out-of-Domain Limitations:** Performance degrades on unseen neural vocoders, diffusion/flow-matching TTS, unseen languages, heavy background noise, and aggressive telephony/social-media codecs (Opus/AAC/AMR). Never claim detection of every future voice-cloning system.
