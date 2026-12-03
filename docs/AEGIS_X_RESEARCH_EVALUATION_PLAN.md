# AEGIS-X — Scientific Research & Reproducible Evaluation Plan

## 1. Benchmark & Dataset Inventory (Truthful Status)

| Modality | Datasets & Feeds | License / Access | Current Status |
|---|---|---|---|
| **Speaker Verification (`ECAPA-TDNN`)** | VoxCeleb1 (`O`, `O-cleaned`, `E`, `H` official trial lists) | CC BY 4.0 (academic access) | `BLOCKED` (`C:\datasets\voxceleb1\` missing; evaluator ready in `research/datasets/prepare_manifests.py`; pretrained SpeechBrain model saw VoxCeleb1+2 dev in training) |
| **Audio Anti-Spoofing (`AASIST` / `RawNet2`)** | ASVspoof 2019 LA (train/dev/frozen eval), ASVspoof 2021 DF | ODC-By v1.0 | `BLOCKED` (`C:\datasets\asvspoof2019_la\` & DF missing; trainer ready in `research/training/train_aasist_la.py`) |
| **Arabic / Egyptian Arabic Speech & Scam Eval** | Curated multilingual challenge/scam test suites + consented real 5s 16 kHz mono WAVs (`tests/fixtures/audio/real/`) | Open / Consented User Fixtures | `BLOCKED` (`tests/fixtures/audio/real/` missing; Egyptian Arabic challenge & NLP benchmark to be built in Phase 3 & Phase 7) |
| **URL Phishing & Redirects** | PhishTank `online-valid.csv` (`42,119`), OpenPhish (`300`), Tranco Top-10k `JZYLY` (`10,000`), `benign_deep_urls.txt` | Public community/research feeds | **Evaluated** (Domain-disjoint `15,211`/`3,218`/`3,242`: `ROC-AUC=0.9553`, `F1=0.9094`, `FPR=0.0255`; deep-benign subset small `n=11`, `FPR=0.4545` — expanded deep-path benign corpus needed; URLhaus requires `Auth-Key`) |
| **QR, Overlay & Cross-Modal Campaigns** | Controlled RFC-2606 QR fixtures, Android manifest/permission threat cases, `fusion_ablation.py` (24 permutations) | Internal reproducible fixtures + empirical scenarios | **Partial** (24-permutation synthetic ablation `Macro-F1=1.0`; QR/Overlay/Campaign real benchmarks planned Phases 5, 7, 10) |

---

## 2. Evaluation Metrics & Protocols

Every research experiment must clearly separate **measured results** from **theoretical expectations** and never fabricate metrics:
- **Speaker Verification**: EER, minDCF (`p_target=0.01, 0.05`), FAR/FRR at operating threshold, ROC-AUC; noise/SNR degradation curves.
- **Anti-Spoofing**: LA/DF EER, min t-DCF, APCER, BPCER, ACER, per-attack EER (`A07–A19`), replay vs neural synthesis breakdown, calibrated ECE.
- **URL, QR & Scam Detection**: Precision, Recall, F1, FPR, FNR, ROC-AUC, ECE on domain-disjoint & time-aware splits (including balanced deep-path benign URLs so path-depth bias is eliminated).
- **Cross-Modal Fusion & Financial Fraud Engine**: Permutation consistency across all `N!` arrival orders, missing-modality Macro-F1 (e.g., Audio-only, URL-only, Overlay-only, 2-of-3), detection latency (ms), alert-suppression ratio.
- **Mobile & Edge Optimization (`SM-A566B`, Android 17)**:
  - FP32 vs INT8/FP16 ONNX parity (`cosine_similarity`, max prob delta, EER/F1 change).
  - Median & p95 latency, Peak PSS/RSS (KB/MB), APK delta (MB), and battery/thermal impact measured on physical `SM-A566B` (`run_physical_android_qa.py`).
