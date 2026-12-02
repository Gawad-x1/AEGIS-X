"""Reproducible speaker verification evaluation runner (AX-310 / AX-1102)."""

from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path

from ai_engine.audio.speaker_verification.evaluation import (
    SpeakerEvalReport,
    SpeakerTrial,
    assert_speaker_disjoint,
    compute_speaker_metrics,
)


def run_speaker_evaluation(
    *,
    calibration_speakers: set[str],
    eval_trials: list[SpeakerTrial],
    applied_threshold: float,
    output_json_path: str | Path | None = None,
) -> SpeakerEvalReport:
    """Enforce speaker-disjoint split guard, compute metrics, and optionally save JSON."""
    eval_speakers = {trial.speaker_id for trial in eval_trials}
    assert_speaker_disjoint(calibration_speakers, eval_speakers)
    report = compute_speaker_metrics(eval_trials, applied_threshold=applied_threshold)

    if output_json_path is not None:
        out_path = Path(output_json_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(asdict(report), indent=2, sort_keys=True), encoding="utf-8")

    return report
