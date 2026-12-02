"""Time-aware URL classifier evaluation and leakage checks (AX-606 / AX-1104)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime
import json
from pathlib import Path


class UrlSplitLeakageError(ValueError):
    """Raised when train and evaluation URLs violate temporal or domain disjointness."""


@dataclass(frozen=True)
class UrlEvalSample:
    """Single labeled URL sample with observation timestamp and registrable domain."""

    url: str
    registrable_domain: str
    observed_at_utc: datetime
    is_malicious: bool
    predicted_score: float


@dataclass(frozen=True)
class UrlEvalReport:
    """Precision, recall, F1, and FPR report on time-aware held-out URLs."""

    total_samples: int
    malicious_count: int
    benign_count: int
    applied_threshold: float
    precision: float
    recall: float
    f1: float
    fpr: float


def assert_time_aware_url_split(
    train_samples: list[UrlEvalSample],
    eval_samples: list[UrlEvalSample],
) -> None:
    """Verify evaluation URLs occur strictly after training cutoff and domains don't overlap."""
    if not train_samples or not eval_samples:
        raise ValueError("Both train_samples and eval_samples must be non-empty.")

    max_train_ts = max(s.observed_at_utc for s in train_samples)
    min_eval_ts = min(s.observed_at_utc for s in eval_samples)
    if min_eval_ts < max_train_ts:
        raise UrlSplitLeakageError(
            "Temporal leakage: eval split contains samples earlier than training cutoff."
        )

    train_domains = {s.registrable_domain.lower() for s in train_samples}
    eval_domains = {s.registrable_domain.lower() for s in eval_samples}
    overlap = train_domains.intersection(eval_domains)
    if overlap:
        sample = ", ".join(sorted(overlap)[:5])
        raise UrlSplitLeakageError(
            f"Domain leakage across train/eval URL splits: {sample}"
        )


def compute_url_metrics(
    eval_samples: list[UrlEvalSample],
    *,
    applied_threshold: float = 0.70,
    output_json_path: str | Path | None = None,
) -> UrlEvalReport:
    """Compute precision, recall, F1, and FPR from actual URL predictions."""
    if not eval_samples:
        raise ValueError("eval_samples must not be empty.")

    tp = fp = tn = fn = 0
    for s in eval_samples:
        pred_pos = s.predicted_score >= applied_threshold
        if pred_pos and s.is_malicious:
            tp += 1
        elif pred_pos and not s.is_malicious:
            fp += 1
        elif not pred_pos and not s.is_malicious:
            tn += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (
        (2.0 * precision * recall) / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    report = UrlEvalReport(
        total_samples=len(eval_samples),
        malicious_count=tp + fn,
        benign_count=tn + fp,
        applied_threshold=round(applied_threshold, 6),
        precision=round(precision, 6),
        recall=round(recall, 6),
        f1=round(f1, 6),
        fpr=round(fpr, 6),
    )

    if output_json_path is not None:
        out_path = Path(output_json_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(asdict(report), indent=2, sort_keys=True), encoding="utf-8")

    return report
