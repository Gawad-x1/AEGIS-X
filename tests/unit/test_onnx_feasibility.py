"""Unit tests for ONNX export feasibility and operator risk inspection (AX-801 / AX-802)."""

from __future__ import annotations

from pathlib import Path

import pytest
import torch

from ai_engine.audio.anti_spoofing import AASISTModel, RawNet2Model
from ai_engine.audio.speaker_verification import ECAPATDNN
from research.evaluation.onnx_feasibility import (
    check_onnx_tooling,
    evaluate_onnx_export_and_parity,
    inspect_model_operator_risks,
)


@pytest.mark.unit
def test_onnx_operator_risk_inspection_and_honest_tooling_report(tmp_path: Path) -> None:
    ecapa = ECAPATDNN(in_mels=80, channels=128, embedding_dim=192)
    ecapa_notes = inspect_model_operator_risks(ecapa)
    assert any("_SERes2Block" in n for n in ecapa_notes)

    aasist = AASISTModel(sinc_channels=16, encoder_channels=(8, 16, 16), graph_dim=16)
    aasist_notes = inspect_model_operator_risks(aasist)
    assert any("SincConv1d" in n for n in aasist_notes)

    rawnet = RawNet2Model(sinc_channels=16, block_channels=(16, 16, 32, 32), gru_hidden=32, fc_dim=32)
    rawnet_notes = inspect_model_operator_risks(rawnet)
    assert any("GRU" in n for n in rawnet_notes)

    has_onnx, has_ort = check_onnx_tooling()
    report = evaluate_onnx_export_and_parity(
        model=aasist,
        sample_input=torch.randn(1, 1, 16000, dtype=torch.float32) * 0.2,
        model_name="aasist-test",
        export_path=tmp_path / "aasist.onnx",
        output_json_path=tmp_path / "feasibility.json",
    )
    assert (tmp_path / "feasibility.json").exists()
    if not (has_onnx and has_ort):
        assert report.status == "TOOLING_UNAVAILABLE"
        assert report.max_abs_diff_vs_pytorch is None
    else:
        assert report.export_succeeded is True
        assert report.within_parity_tolerance is True
