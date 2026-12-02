# AX-1110 — Research Reproducibility Guide

## 1. Reproducing Software & Synthetic Verification Suites

1. Install Python environment:
   ```powershell
   pip install -e ".[dev,backend]"
   ```
2. Run full automated unit, integration, security, and permutation tests:
   ```powershell
   pytest -v
   ```
3. Run controlled synthetic fusion ablation (`SYNTHETIC_CONTROLLED_SCENARIO` only):
   ```powershell
   python -c "from research.experiments.fusion_ablation import run_fusion_ablation_study; print(run_fusion_ablation_study('artifacts/ablation_synthetic.json'))"
   ```

## 2. Reproducing Real-Dataset Experiments (When Authorized Datasets Are Acquired)

1. Verify dataset licenses and generate a leakage-checked manifest via `research/datasets/manifest.py`.
2. Train AASIST and RawNet2 under identical seeds and splits via `research/training/antispoof_train.py`.
3. Evaluate speaker (`research/evaluation/speaker_eval.py`), anti-spoof (`research/evaluation/antispoof_eval.py`), URL (`research/evaluation/url_eval.py`), and FP32/INT8 quantization (`research/evaluation/model_benchmark.py`).
4. Populate `TBD` cells in `docs/research_methodology/ieee_paper_draft.md` solely from saved JSON output artifacts.
