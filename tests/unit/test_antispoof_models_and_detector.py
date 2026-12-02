"""Unit tests for AASIST, RawNet2, spoof detector, and replay adapter (AX-403..AX-407)."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest
import torch

from ai_engine.audio.anti_spoofing import (
    AASISTModel,
    AasistSpoofDetector,
    AntiSpoofProvenance,
    ExperimentalReplayAnalyzer,
    RawNet2Model,
    RawNet2SpoofDetector,
)
from ai_engine.audio.speaker_verification.provenance import compute_file_sha256
from ai_engine.contracts import AntiSpoofDetector
from ai_engine.fusion.schemas import EventStatus, EventType


@pytest.mark.unit
def test_aasist_and_rawnet2_default_forward_pass_shapes() -> None:
    x = torch.randn(2, 1, 64600, dtype=torch.float32) * 0.2

    aasist = AASISTModel()
    aasist.eval()
    with torch.inference_mode():
        logits_a = aasist(x)
    assert logits_a.shape == (2, 2)
    assert torch.all(torch.isfinite(logits_a))

    rawnet = RawNet2Model()
    rawnet.eval()
    with torch.inference_mode():
        logits_r = rawnet(x)
    assert logits_r.shape == (2, 2)
    assert torch.all(torch.isfinite(logits_r))


@pytest.mark.unit
def test_spoof_detectors_return_model_unavailable_when_checkpoint_missing_or_corrupt(
    tmp_path: Path,
) -> None:
    det_unavail = AasistSpoofDetector()
    assert isinstance(det_unavail, AntiSpoofDetector)
    assert det_unavail.is_available is False

    res = det_unavail.predict(np.zeros(24000, dtype=np.float32))
    assert res.status == EventStatus.MODEL_UNAVAILABLE
    assert res.spoof_score is None
    assert res.model_version == "unavailable"

    ev = det_unavail.to_security_event(res, correlation_id="corr-spoof-unavail")
    assert ev.event_type == EventType.AUDIO_ANTI_SPOOF
    assert ev.status == EventStatus.MODEL_UNAVAILABLE
    assert ev.risk_score is None

    # Corrupt / mismatched SHA-256
    ckpt = tmp_path / "aasist_bad.pt"
    torch.save(AASISTModel(sinc_channels=16, encoder_channels=(8, 16, 16), graph_dim=16).state_dict(), ckpt)
    bad_det = AasistSpoofDetector(
        checkpoint_path=ckpt,
        provenance=AntiSpoofProvenance(model_version="aasist-v1", expected_sha256="f" * 64),
        model_kwargs={"sinc_channels": 16, "encoder_channels": (8, 16, 16), "graph_dim": 16},
    )
    assert bad_det.is_available is False
    assert "SHA-256 mismatch" in (bad_det.load_error or "")


@pytest.mark.unit
def test_verified_aasist_and_rawnet2_detectors_and_experimental_replay_adapter(
    tmp_path: Path,
) -> None:
    torch.manual_seed(55)
    model_kwargs = {"sinc_channels": 16, "encoder_channels": (8, 16, 16), "graph_dim": 16}
    ckpt = tmp_path / "aasist_ok.pt"
    torch.save(AASISTModel(**model_kwargs).state_dict(), ckpt)
    sha = compute_file_sha256(ckpt)

    det = AasistSpoofDetector(
        checkpoint_path=ckpt,
        provenance=AntiSpoofProvenance(
            model_id="aegis-aasist-test",
            model_version="test-v1",
            expected_sha256=sha,
        ),
        model_kwargs=model_kwargs,
    )
    assert det.is_available is True

    # Silence triggers INSUFFICIENT_AUDIO without fabricating a spoof score
    silent_res = det.predict(np.zeros(24000, dtype=np.float32))
    assert silent_res.status == EventStatus.INSUFFICIENT_AUDIO
    assert silent_res.spoof_score is None

    # Valid signal produces calibrated spoof_score in [0, 1] and canonical event
    t = np.linspace(0.0, 1.5, 24000, endpoint=False)
    tone = (0.3 * np.sin(2 * np.pi * 240 * t)).astype(np.float32)
    res = det.predict(tone)
    assert res.status in {EventStatus.GENUINE, EventStatus.SPOOF_SUSPECTED, EventStatus.UNCERTAIN}
    assert res.spoof_score is not None and 0.0 <= res.spoof_score <= 1.0
    ev = det.to_security_event(res, correlation_id="corr-spoof-ok")
    assert ev.risk_score == res.spoof_score

    # RawNet2 detector verification
    r_kwargs = {
        "sinc_channels": 16,
        "block_channels": (16, 16, 32, 32),
        "gru_hidden": 32,
        "fc_dim": 32,
    }
    r_ckpt = tmp_path / "rawnet_ok.pt"
    torch.save(RawNet2Model(**r_kwargs).state_dict(), r_ckpt)
    r_sha = compute_file_sha256(r_ckpt)
    r_det = RawNet2SpoofDetector(
        checkpoint_path=r_ckpt,
        provenance=AntiSpoofProvenance(
            model_id="aegis-rawnet2-test",
            architecture="rawnet2",
            model_version="rawnet-test-v1",
            expected_sha256=r_sha,
        ),
        model_kwargs=r_kwargs,
    )
    assert r_det.is_available is True
    r_res = r_det.predict(tone)
    assert r_res.spoof_score is not None

    # Experimental replay analyzer stays separated & explicitly unvalidated
    replay = ExperimentalReplayAnalyzer()
    rep_res = replay.analyze(tone, sample_rate_hz=16000)
    assert rep_res.is_experimental is True
    assert rep_res.validation_status == "UNVALIDATED_EXPERIMENTAL"
    assert rep_res.status == EventStatus.UNCERTAIN
    assert rep_res.experimental_replay_indicator is None
