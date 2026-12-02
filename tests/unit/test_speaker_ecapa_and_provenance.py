"""Unit tests for ECAPA-TDNN provenance, checkpoint integrity, and embedding extraction (AX-301 / AX-303)."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest
import torch

from ai_engine.audio.speaker_verification import (
    ECAPATDNN,
    EcapaTdnnEmbedder,
    ModelProvenanceRecord,
    compute_file_sha256,
    verify_checkpoint_integrity,
)


def _create_test_ecapa_checkpoint(path: Path, *, channels: int = 128) -> tuple[Path, str]:
    torch.manual_seed(1234)
    model = ECAPATDNN(in_mels=80, channels=channels, embedding_dim=192)
    torch.save(model.state_dict(), path)
    return path, compute_file_sha256(path)


@pytest.mark.unit
def test_missing_or_corrupted_checkpoint_returns_model_unavailable(tmp_path: Path) -> None:
    # No checkpoint provided
    embedder_none = EcapaTdnnEmbedder()
    assert embedder_none.is_available is False
    out = embedder_none.extract_embedding(np.zeros(16000, dtype=np.float32))
    assert out.available is False
    assert out.embedding is None
    assert out.model_version == "unavailable"

    # Missing file
    missing_path = tmp_path / "does_not_exist.pt"
    prov = ModelProvenanceRecord(model_version="ecapa-test-v1")
    embedder_missing = EcapaTdnnEmbedder(checkpoint_path=missing_path, provenance=prov)
    assert embedder_missing.is_available is False

    # SHA-256 mismatch
    ckpt_path, _ = _create_test_ecapa_checkpoint(tmp_path / "ecapa_test.pt")
    bad_prov = ModelProvenanceRecord(
        model_version="ecapa-test-v1",
        expected_sha256="0" * 64,
    )
    verif = verify_checkpoint_integrity(ckpt_path, bad_prov)
    assert verif.is_valid is False
    assert "SHA-256 mismatch" in (verif.failure_reason or "")
    embedder_tampered = EcapaTdnnEmbedder(
        checkpoint_path=ckpt_path, provenance=bad_prov, channels=128
    )
    assert embedder_tampered.is_available is False


@pytest.mark.unit
def test_verified_ecapa_checkpoint_extracts_reproducible_unit_embedding(tmp_path: Path) -> None:
    ckpt_path, sha = _create_test_ecapa_checkpoint(tmp_path / "ecapa_verified.pt", channels=128)
    prov = ModelProvenanceRecord(
        model_id="aegis-ecapa-test",
        model_version="test-fixture-v1",
        expected_sha256=sha,
        is_production_pretrained=False,
    )
    embedder = EcapaTdnnEmbedder(checkpoint_path=ckpt_path, provenance=prov, channels=128)
    assert embedder.is_available is True
    assert embedder.loaded_sha256 == sha

    t = np.linspace(0.0, 1.5, 24000, endpoint=False)
    wav = (0.3 * np.sin(2 * np.pi * 220 * t)).astype(np.float32)

    out1 = embedder.extract_embedding(wav)
    out2 = embedder.extract_embedding(wav)

    assert out1.available is True
    assert out1.embedding is not None
    assert out1.embedding.shape == (192,)
    assert out1.embedding.dtype == np.float32
    assert np.all(np.isfinite(out1.embedding))
    assert float(np.linalg.norm(out1.embedding)) == pytest.approx(1.0, abs=1e-4)
    assert out2.embedding is not None
    assert np.allclose(out1.embedding, out2.embedding, atol=1e-6)
