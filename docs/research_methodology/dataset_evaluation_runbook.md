# AEGIS-X — Phase C & D: Scientific Dataset Evaluation Runbook

**Status:** Reproducible evaluation pipelines and leakage guards are implemented and unit-tested; licensed speaker/anti-spoofing corpora (`VoxCeleb1/2`, `ASVspoof 2019/2021`) are not bundled in the repository and must be supplied under institutional license.

## 1. Phase C — Voice Biometrics & Anti-Spoofing (`VoxCeleb` & `ASVspoof`)

1. **Leakage & Split Provenance Audit (`research/datasets/manifest.py`)**:
   - Record dataset license, source URL, preprocessing version, and SHA-256 protocol hashes using `DatasetManifest`.
   - Enforce zero speaker overlap across train/dev/eval via `manifest.verify_split_leakage()` and `assert_speaker_disjoint(...)` plus attack-generator disjointness for cross-domain spoofing.
2. **Speaker Verification Metrics (`research/evaluation/speaker_eval.py`)**:
   - Run ECAPA-TDNN (`models/ecapa_tdnn/embedding_model.ckpt` FP32 and `models/ecapa_tdnn/ecapa_tdnn.onnx`) on speaker-disjoint VoxCeleb1-O / VoxCeleb2 trials to compute **EER, FAR, and FRR** at both EER-optimal and production thresholds (`score >= 0.35`).
   - Run INT8 dynamic quantization calibration ONLY on speaker-disjoint dev splits before enabling on Android (`AX-802`).
3. **Anti-Spoofing Metrics (`research/evaluation/antispoof_eval.py`)**:
   - Evaluate AASIST (`models/aasist/AASIST.pth` / `aasist.onnx`) vs RawNet2 baseline on ASVspoof 2019 LA Eval (`bonafide` vs `A07..A19` unseen spoofing attacks) and ASVspoof 2021 DF codecs to compute **EER, APCER, BPCER, ACER**, and **cross-domain degradation**.
   - Never merge synthetic test tones or emulator HAL buffers into VoxCeleb/ASVspoof scientific tables.

## 2. Phase D — URL Intelligence Calibration (`OpenPhish`, `URLhaus`, `Tranco`)

1. Execute live domain-disjoint evaluation & logistic calibration check:
   ```powershell
   python research/evaluation/url_live_eval.py
   ```
   Outputs metrics to `research/evaluation/url_reports/url_live_eval_report.json`.
2. **URLhaus Auth-Key Provisioning**: Since 21 October 2026, `abuse.ch` URLhaus online text exports return `HTTP 410 Gone` without an `Auth-Key` header (`https://auth.abuse.ch/`). Supply `auth_key=...` to `UrlHausFeedAdapter` to combine malicious payload APK feeds with OpenPhish phishing feeds and multi-path benign crawl data before flipping `UrlClassifierConfig.is_placeholder = False`.
