"""Anti-spoofing metrics (EER, APCER, BPCER, ACER) and cross-domain evaluation (AX-408 / AX-409)."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np


@dataclass(frozen=True)
class AntiSpoofTrial:
    """Single labeled anti-spoofing prediction with domain/attack metadata."""

    utterance_id: str
    speaker_id: str
    spoof_score: float  # P(spoof) in [0, 1]
    is_spoof: bool
    attack_id: str = "bonafide"
    domain: str = "in_domain"
    codec: str = "raw_pcm"


@dataclass(frozen=True)
class AntiSpoofEvalReport:
    """Protocol-appropriate anti-spoofing metrics generated from actual predictions."""

    total_trials: int
    bonafide_trials: int
    spoof_trials: int
    eer: float
    eer_threshold: float
    applied_threshold: float
    bpcer: float
    apcer_overall: float
    apcer_worst_attack: float
    apcer_by_attack: dict[str, float]
    acer: float


@dataclass(frozen=True)
class CrossDomainReport:
    """Cross-domain degradation report comparing baseline vs shifted domains/codecs."""

    baseline_domain: str
    baseline_eer: float
    domain_eers: dict[str, float]
    eer_degradation_by_domain: dict[str, float]
    codec_eers: dict[str, float]
    limitations_summary: str


def compute_antispoof_metrics(
    trials: list[AntiSpoofTrial],
    *,
    applied_threshold: float = 0.5,
) -> AntiSpoofEvalReport:
    """Compute EER, APCER (overall & worst-attack), BPCER, and ACER from predictions."""
    if not trials:
        raise ValueError("trials must not be empty.")

    bonafide_scores = np.array([t.spoof_score for t in trials if not t.is_spoof], dtype=np.float64)
    spoof_scores = np.array([t.spoof_score for t in trials if t.is_spoof], dtype=np.float64)
    if bonafide_scores.size == 0 or spoof_scores.size == 0:
        raise ValueError("Need both bonafide and spoof trials to compute EER/APCER/BPCER.")

    candidates = np.unique(np.concatenate([bonafide_scores, spoof_scores]))
    # False Acceptance of Spoof (APCER) vs False Rejection of Bonafide (BPCER)
    apcers = np.array([float(np.mean(spoof_scores < thr)) for thr in candidates])
    bpcers = np.array([float(np.mean(bonafide_scores >= thr)) for thr in candidates])

    eer_idx = int(np.argmin(np.abs(apcers - bpcers)))
    eer = float(0.5 * (apcers[eer_idx] + bpcers[eer_idx]))
    eer_thr = float(candidates[eer_idx])

    bpcer_at_thr = float(np.mean(bonafide_scores >= applied_threshold))
    apcer_overall = float(np.mean(spoof_scores < applied_threshold))

    attacks: dict[str, list[float]] = {}
    for trial in trials:
        if trial.is_spoof:
            attacks.setdefault(trial.attack_id, []).append(trial.spoof_score)

    apcer_by_attack: dict[str, float] = {
        attack_id: round(float(np.mean(np.array(scores) < applied_threshold)), 6)
        for attack_id, scores in sorted(attacks.items())
    }
    worst_apcer = max(apcer_by_attack.values()) if apcer_by_attack else apcer_overall
    acer = 0.5 * (worst_apcer + bpcer_at_thr)

    return AntiSpoofEvalReport(
        total_trials=len(trials),
        bonafide_trials=int(bonafide_scores.size),
        spoof_trials=int(spoof_scores.size),
        eer=round(eer, 6),
        eer_threshold=round(eer_thr, 6),
        applied_threshold=round(applied_threshold, 6),
        bpcer=round(bpcer_at_thr, 6),
        apcer_overall=round(apcer_overall, 6),
        apcer_worst_attack=round(worst_apcer, 6),
        apcer_by_attack=apcer_by_attack,
        acer=round(acer, 6),
    )


def evaluate_cross_domain(
    trials: list[AntiSpoofTrial],
    *,
    baseline_domain: str = "in_domain",
    applied_threshold: float = 0.5,
) -> CrossDomainReport:
    """Compare performance across domains and codecs to quantify out-of-domain degradation."""
    by_domain: dict[str, list[AntiSpoofTrial]] = {}
    by_codec: dict[str, list[AntiSpoofTrial]] = {}
    for trial in trials:
        by_domain.setdefault(trial.domain, []).append(trial)
        by_codec.setdefault(trial.codec, []).append(trial)

    if baseline_domain not in by_domain:
        raise ValueError(f"Baseline domain '{baseline_domain}' not present in trials.")

    domain_eers: dict[str, float] = {}
    for domain, subset in sorted(by_domain.items()):
        has_both = any(t.is_spoof for t in subset) and any(not t.is_spoof for t in subset)
        if has_both:
            domain_eers[domain] = compute_antispoof_metrics(
                subset, applied_threshold=applied_threshold
            ).eer

    baseline_eer = domain_eers[baseline_domain]
    degradation = {
        dom: round(eer - baseline_eer, 6) for dom, eer in domain_eers.items() if dom != baseline_domain
    }

    codec_eers: dict[str, float] = {}
    for codec, subset in sorted(by_codec.items()):
        has_both = any(t.is_spoof for t in subset) and any(not t.is_spoof for t in subset)
        if has_both:
            codec_eers[codec] = compute_antispoof_metrics(
                subset, applied_threshold=applied_threshold
            ).eer

    worst_shift = max(degradation.values(), default=0.0)
    summary = (
        f"Baseline ({baseline_domain}) EER={baseline_eer:.4f}; "
        f"worst domain EER shift={worst_shift:+.4f}. "
        "Degradation under unseen generators/codecs confirms out-of-domain limits."
    )
    return CrossDomainReport(
        baseline_domain=baseline_domain,
        baseline_eer=baseline_eer,
        domain_eers=domain_eers,
        eer_degradation_by_domain=degradation,
        codec_eers=codec_eers,
        limitations_summary=summary,
    )
