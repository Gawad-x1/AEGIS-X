"""Speaker verification evaluation metrics and leakage-prevention guards (AX-310)."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np


class SpeakerLeakageError(ValueError):
    """Raised when train/calibration and evaluation speaker sets overlap."""


@dataclass(frozen=True)
class SpeakerTrial:
    """Single verification evaluation trial with session/device metadata."""

    speaker_id: str
    score: float
    is_target: bool  # True = genuine speaker, False = impostor
    session_match: bool = True
    device_match: bool = True


@dataclass(frozen=True)
class SpeakerEvalReport:
    """Reproducible speaker verification evaluation metrics."""

    total_trials: int
    genuine_trials: int
    impostor_trials: int
    eer: float
    eer_threshold: float
    far_at_threshold: float
    frr_at_threshold: float
    applied_threshold: float
    brier_score: float
    cross_session_frr: float | None
    cross_device_frr: float | None


def assert_speaker_disjoint(
    train_or_cal_speakers: set[str],
    eval_speakers: set[str],
) -> None:
    """Prevent speaker leakage between training/calibration and evaluation splits."""
    overlap = train_or_cal_speakers.intersection(eval_speakers)
    if overlap:
        sample = ", ".join(sorted(overlap)[:5])
        raise SpeakerLeakageError(
            f"Speaker leakage detected: {len(overlap)} overlapping speaker(s), e.g. {sample}."
        )


def compute_speaker_metrics(
    trials: list[SpeakerTrial],
    *,
    applied_threshold: float,
) -> SpeakerEvalReport:
    """Compute EER, FAR, FRR, Brier calibration score, and cross-session/device breakdowns."""
    if not trials:
        raise ValueError("trials must not be empty.")

    gen_scores = np.array([t.score for t in trials if t.is_target], dtype=np.float64)
    imp_scores = np.array([t.score for t in trials if not t.is_target], dtype=np.float64)
    if gen_scores.size == 0 or imp_scores.size == 0:
        raise ValueError("Need both genuine and impostor trials to compute EER/FAR/FRR.")

    candidates = np.unique(np.concatenate([gen_scores, imp_scores]))
    fars = np.array([float(np.mean(imp_scores >= thr)) for thr in candidates])
    frrs = np.array([float(np.mean(gen_scores < thr)) for thr in candidates])

    eer_idx = int(np.argmin(np.abs(fars - frrs)))
    eer = float(0.5 * (fars[eer_idx] + frrs[eer_idx]))
    eer_threshold = float(candidates[eer_idx])

    far_at_thr = float(np.mean(imp_scores >= applied_threshold))
    frr_at_thr = float(np.mean(gen_scores < applied_threshold))

    # Brier calibration score using unit-mapped cosine probability proxy 0.5 * (score + 1)
    probs = np.clip(0.5 * (np.array([t.score for t in trials]) + 1.0), 0.0, 1.0)
    labels = np.array([1.0 if t.is_target else 0.0 for t in trials], dtype=np.float64)
    brier = float(np.mean(np.square(probs - labels)))

    cross_session_gen = [t.score for t in trials if t.is_target and not t.session_match]
    cross_device_gen = [t.score for t in trials if t.is_target and not t.device_match]

    cross_session_frr = (
        float(np.mean(np.array(cross_session_gen) < applied_threshold))
        if cross_session_gen
        else None
    )
    cross_device_frr = (
        float(np.mean(np.array(cross_device_gen) < applied_threshold))
        if cross_device_gen
        else None
    )

    return SpeakerEvalReport(
        total_trials=len(trials),
        genuine_trials=int(gen_scores.size),
        impostor_trials=int(imp_scores.size),
        eer=round(eer, 6),
        eer_threshold=round(eer_threshold, 6),
        far_at_threshold=round(far_at_thr, 6),
        frr_at_threshold=round(frr_at_thr, 6),
        applied_threshold=round(applied_threshold, 6),
        brier_score=round(brier, 6),
        cross_session_frr=round(cross_session_frr, 6) if cross_session_frr is not None else None,
        cross_device_frr=round(cross_device_frr, 6) if cross_device_frr is not None else None,
    )
