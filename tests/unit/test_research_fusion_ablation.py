"""Unit tests for Phase 11 fusion evaluation and ablation study harness (AX-1105 / AX-1106)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from research.experiments.fusion_ablation import run_fusion_ablation_study


@pytest.mark.unit
def test_synthetic_fusion_ablation_study_generates_measured_report(tmp_path: Path) -> None:
    out_json = tmp_path / "ablation.json"
    results = run_fusion_ablation_study(output_json_path=out_json)

    assert out_json.exists()
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["benchmark_type"] == "SYNTHETIC_CONTROLLED_SCENARIO"
    assert len(results) == 8

    by_name = {r.variant_name: r for r in results}
    full = by_name["full_order_agnostic_baseline"]
    speaker_only = by_name["single_modality_speaker_only"]

    assert full.is_synthetic_benchmark is True
    assert full.permutation_agreement_rate == pytest.approx(1.0)
    assert full.macro_f1 >= speaker_only.macro_f1
