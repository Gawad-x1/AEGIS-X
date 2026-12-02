"""Reproducible anti-spoofing evaluation runner comparing AASIST and RawNet2 (AX-408 / AX-409)."""

from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path

import torch
import torch.nn.functional as F

from ai_engine.audio.anti_spoofing.evaluation import (
    AntiSpoofEvalReport,
    AntiSpoofTrial,
    CrossDomainReport,
    compute_antispoof_metrics,
    evaluate_cross_domain,
)


def evaluate_model_on_trials(
    *,
    model: torch.nn.Module,
    waveforms: torch.Tensor,
    is_spoof_labels: list[bool],
    utterance_ids: list[str],
    speaker_ids: list[str],
    attack_ids: list[str] | None = None,
    domains: list[str] | None = None,
    codecs: list[str] | None = None,
    applied_threshold: float = 0.5,
    baseline_domain: str = "in_domain",
    output_json_path: str | Path | None = None,
) -> tuple[AntiSpoofEvalReport, CrossDomainReport]:
    """Run deterministic inference over evaluation waveforms and compute metrics."""
    model.eval()
    n = len(utterance_ids)
    attacks = attack_ids or [("spoof" if s else "bonafide") for s in is_spoof_labels]
    doms = domains or [baseline_domain] * n
    cdcs = codecs or ["raw_pcm"] * n

    with torch.inference_mode():
        logits = model(waveforms)
        probs = F.softmax(logits, dim=-1)[:, 1].detach().cpu().tolist()

    trials = [
        AntiSpoofTrial(
            utterance_id=utterance_ids[i],
            speaker_id=speaker_ids[i],
            spoof_score=float(probs[i]),
            is_spoof=is_spoof_labels[i],
            attack_id=attacks[i],
            domain=doms[i],
            codec=cdcs[i],
        )
        for i in range(n)
    ]

    eval_report = compute_antispoof_metrics(trials, applied_threshold=applied_threshold)
    cross_domain_report = evaluate_cross_domain(
        trials,
        baseline_domain=baseline_domain,
        applied_threshold=applied_threshold,
    )

    if output_json_path is not None:
        out_path = Path(output_json_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "overall": asdict(eval_report),
            "cross_domain": asdict(cross_domain_report),
        }
        out_path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")

    return eval_report, cross_domain_report
