# AX-1108 — DTH-GAT Research Gate

**Current Decision:** **DO NOT IMPLEMENT DTH-GAT YET (`BLOCKED_PENDING_DATASET`).**

## 1. Rationale

Per AEGIS-X engineering and academic rigor rules, the baseline cross-modal engine (`BaselineFusionEngine`) is an interpretable, deterministic rule-and-threshold aggregator (`AX-106`) and must **never** be mislabeled as a Graph Attention Network (GAT) or hypergraph model.

## 2. Mandatory Gate Criteria Before Implementing DTH-GAT

DTH-GAT may enter implementation only after all four criteria are met and recorded:
1. **Labeled Cross-Modal Dataset Scale:** >= 1,000 multi-modal interaction sequences spanning genuine, voice-cloned, replay, phishing-URL, and mixed-order attacks (not synthetic unit fixtures).
2. **Disjoint Evaluation Splits:** Verified speaker-disjoint, session-disjoint, and time-aware domain-disjoint partitions (`AX-310`, `AX-401`, `AX-606`).
3. **Baseline Benchmark Complete:** Measured `macro-F1`, detection latency, and permutation robustness recorded for `BaselineFusionEngine` and all single-modality/ablation baselines (`AX-1105`, `AX-1106`).
4. **Statistical Superiority & On-Device Budget:** DTH-GAT must beat the calibrated interpretable baseline on held-out `macro-F1` without sacrificing safety invariants or mobile latency targets.
