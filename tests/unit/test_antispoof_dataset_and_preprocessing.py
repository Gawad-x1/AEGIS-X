"""Unit tests for anti-spoofing dataset manifest and protocol preprocessing (AX-401 / AX-402)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pytest
import torch

from ai_engine.audio.anti_spoofing import (
    AntiSpoofPreprocessConfig,
    AntiSpoofPreprocessor,
    apply_training_augmentation,
)
from research.datasets.manifest import (
    DatasetManifest,
    DatasetSplitSummary,
    compute_protocol_sha256,
    load_dataset_manifest,
    save_dataset_manifest,
)


@pytest.mark.unit
def test_dataset_manifest_verifies_split_leakage_and_roundtrip(tmp_path: Path) -> None:
    proto_hash = compute_protocol_sha256(["spk1 utt1 bonafide", "spk2 utt2 spoof"])
    manifest = DatasetManifest(
        dataset_id="asvspoof-2019-la-audit",
        version="1.0",
        source_url="https://datashare.ed.ac.uk/handle/10283/3336",
        license_name="CC-BY-4.0",
        permitted_use_verified=True,
        access_terms_notes="Research evaluation terms verified before acquisition.",
        recorded_at_utc=datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc),
        preprocessing_config_version="antispoof-pre-1.0.0",
        splits=(
            DatasetSplitSummary(
                split_name="train",
                utterance_count=2,
                bonafide_count=1,
                spoof_count=1,
                speaker_ids=("spk1", "spk2"),
                attack_types=("A01",),
                protocol_sha256=proto_hash,
            ),
            DatasetSplitSummary(
                split_name="eval",
                utterance_count=2,
                bonafide_count=1,
                spoof_count=1,
                speaker_ids=("spk3", "spk4"),
                attack_types=("A07",),
                protocol_sha256=proto_hash,
            ),
        ),
    )

    out_path = save_dataset_manifest(manifest, tmp_path / "manifest.json")
    loaded = load_dataset_manifest(out_path)
    assert loaded == manifest

    leaky_manifest = manifest.model_copy(
        update={
            "splits": (
                manifest.splits[0],
                manifest.splits[1].model_copy(update={"speaker_ids": ("spk2", "spk4")}),
            )
        }
    )
    with pytest.raises(ValueError, match="Speaker leakage"):
        leaky_manifest.verify_split_leakage()


@pytest.mark.unit
def test_antispoof_preprocessing_framing_and_deterministic_augmentation() -> None:
    pre = AntiSpoofPreprocessor(
        AntiSpoofPreprocessConfig(
            target_num_samples=64600,
            short_utterance_policy="tile_repeat",
            long_utterance_policy="center_crop",
        )
    )

    short_wav = torch.randn(1, 24000, dtype=torch.float32) * 0.2
    framed_short = pre.prepare_tensor(short_wav)
    assert framed_short.waveform.shape == (1, 64600)
    assert framed_short.original_num_frames == 24000
    assert framed_short.framing_policy_applied == "tile_repeated_24000_to_64600"

    long_wav = torch.randn(1, 80000, dtype=torch.float32) * 0.2
    framed_long = pre.prepare_tensor(long_wav)
    assert framed_long.waveform.shape == (1, 64600)
    assert framed_long.framing_policy_applied == "center_cropped_80000_to_64600"

    aug1 = apply_training_augmentation(framed_short.waveform, rng=np.random.default_rng(11))
    aug2 = apply_training_augmentation(framed_short.waveform, rng=np.random.default_rng(11))
    assert torch.allclose(aug1, aug2)
