"""Unit tests for Phase 12 research audit, evaluation, and training runners (synthetic fixtures only)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import wave

import numpy as np
import pytest
import torch

from ai_engine.audio.anti_spoofing.aasist_upstream import UpstreamAASISTModel
from ai_engine.audio.anti_spoofing.evaluation import AntiSpoofTrial
from ai_engine.url import UrlLexicalClassifier
from research.datasets import prepare_manifests
from research.evaluation.url_live_eval import _ece, _fit_logistic
from research.training import train_aasist_la


def _write_synthetic_wav(path: Path, freq_hz: float, duration_s: float = 1.2, sr: int = 16000) -> None:
    """Create a deterministic synthetic 16 kHz mono PCM16 WAV fixture (non-human test fixture)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    t = np.linspace(0.0, duration_s, int(sr * duration_s), endpoint=False, dtype=np.float32)
    samples = 0.25 * np.sin(2.0 * np.pi * freq_hz * t) + 0.05 * np.cos(2.0 * np.pi * (freq_hz * 2.1) * t)
    pcm16 = np.clip(samples * 32767.0, -32768, 32767).astype("<i2")
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(pcm16.tobytes())


def test_compute_roc_auc_and_min_dcf() -> None:
    assert prepare_manifests.compute_roc_auc([0.9, 0.8, 0.2, 0.1], [True, True, False, False]) == 1.0
    assert prepare_manifests.compute_roc_auc([0.5, 0.5], [True, False]) == 0.5
    with pytest.raises(ValueError):
        prepare_manifests.compute_roc_auc([0.5, 0.6], [True, True])

    assert prepare_manifests.compute_min_dcf([0.9, 0.8, 0.1, 0.05], [True, True, False, False], p_target=0.01) == 0.0
    assert prepare_manifests.compute_min_dcf([0.9, 0.8, 0.1, 0.05], [True, True, False, False], p_target=0.05) == 0.0
    with pytest.raises(ValueError):
        prepare_manifests.compute_min_dcf([0.5], [True])


def test_inspect_local_dataset_availability_blocked_honestly(tmp_path: Path) -> None:
    status = prepare_manifests.inspect_local_dataset_availability(tmp_path)
    assert set(status.keys()) == {"voxceleb1_2", "asvspoof2019_la", "asvspoof2021_df"}
    for entry in status.values():
        assert entry["available"] is False
        assert entry["status"] == "BLOCKED_PENDING_LICENSED_DATASET"
        assert entry["eer"] is None
        assert entry["apcer"] is None


def test_step0_audit_voxceleb1_and_asvspoof_real_counts_and_md5(tmp_path: Path) -> None:
    missing_report = prepare_manifests.run_step0_audit(
        voxceleb1_root=tmp_path / "missing_vox",
        asvspoof2019_la_root=tmp_path / "missing_la",
        asvspoof2021_df_root=None,
    )
    for ds_id in ("voxceleb1", "asvspoof2019_la", "asvspoof2021_df"):
        ds = missing_report["datasets"][ds_id]  # type: ignore[index]
        assert ds["status"] == "BLOCKED"
        assert ds["license"]
        assert ds["citations"]

    vox_root = tmp_path / "voxceleb1"
    u1 = vox_root / "wav" / "id10270" / "sess1" / "00001.wav"
    u2 = vox_root / "wav" / "id10270" / "sess2" / "00002.wav"
    u3 = vox_root / "wav" / "id10271" / "sess1" / "00001.wav"
    _write_synthetic_wav(u1, 200.0)
    _write_synthetic_wav(u2, 205.0)
    _write_synthetic_wav(u3, 480.0)
    trials_file = vox_root / "veri_test2.txt"
    trials_file.write_text(
        "1 id10270/sess1/00001.wav id10270/sess2/00002.wav\n"
        "0 id10270/sess1/00001.wav id10271/sess1/00001.wav\n",
        encoding="utf-8",
    )
    md5_val = hashlib.md5(trials_file.read_bytes()).hexdigest()
    (vox_root / "checksum.md5").write_text(f"{md5_val}  veri_test2.txt\n", encoding="utf-8")

    vox_audit = prepare_manifests.audit_voxceleb1(vox_root)
    assert vox_audit["status"] == "AVAILABLE"
    assert vox_audit["file_counts"] == {"wav": 3, "trial_lists": 1}
    assert vox_audit["md5_verification"]["status"] == "VERIFIED"  # type: ignore[index]

    vox_step1 = prepare_manifests.evaluate_voxceleb1_official_lists(voxceleb1_root=vox_root)
    assert vox_step1["status"] == "EVALUATED"
    assert vox_step1["retrained"] is False
    o_res = vox_step1["results"]["VoxCeleb1-O-cleaned"]  # type: ignore[index]
    assert 0.0 <= o_res["roc_auc"] <= 1.0
    assert o_res["min_dcf_p01"] >= 0.0
    assert o_res["min_dcf_p05"] >= 0.0


def test_run_voxceleb_and_asvspoof_eval_on_synthetic_fixtures(tmp_path: Path) -> None:
    vox_root = tmp_path / "voxceleb"
    a1 = vox_root / "spkA" / "sess1" / "u1.wav"
    a2 = vox_root / "spkA" / "sess2" / "u2.wav"
    b1 = vox_root / "spkB" / "sess1" / "u1.wav"
    _write_synthetic_wav(a1, 220.0)
    _write_synthetic_wav(a2, 220.0)
    _write_synthetic_wav(b1, 520.0)

    pairs = vox_root / "pairs.txt"
    pairs.write_text(
        "1 spkA/sess1/u1.wav spkA/sess2/u2.wav\n"
        "0 spkA/sess1/u1.wav spkB/sess1/u1.wav\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Speaker leakage"):
        prepare_manifests.run_voxceleb_eval(
            voxceleb_root=vox_root,
            pairs_file=pairs,
            calibration_speakers={"spkA"},
        )

    vox_res = prepare_manifests.run_voxceleb_eval(
        voxceleb_root=vox_root,
        pairs_file=pairs,
        calibration_speakers={"spkCalib"},
        threshold=0.35,
    )
    assert vox_res["status"] == "EVALUATED"
    assert 0.0 <= vox_res["roc_auc"] <= 1.0
    assert vox_res["eer"] is not None

    spoof_dir = tmp_path / "asvspoof" / "flac"
    _write_synthetic_wav(spoof_dir / "LA_0001.wav", 180.0, duration_s=4.04)
    _write_synthetic_wav(spoof_dir / "LA_0002.wav", 440.0, duration_s=4.04)
    asv_proto = tmp_path / "asvspoof" / "proto.txt"
    asv_proto.write_text(
        "LA_001 LA_0001 - - bonafide\n"
        "LA_002 LA_0002 - A17 spoof\n",
        encoding="utf-8",
    )
    asv_res = prepare_manifests.run_asvspoof_eval(
        audio_dir=spoof_dir,
        protocol_file=asv_proto,
        dataset_label="asvspoof2019_la",
        threshold=0.5,
    )
    assert asv_res["status"] == "EVALUATED"
    assert 0.0 <= asv_res["roc_auc"] <= 1.0
    assert asv_res["metrics"]["acer"] is not None


def test_step2_aasist_la_metrics_init_and_smoke_resume(tmp_path: Path) -> None:
    model = UpstreamAASISTModel()
    train_aasist_la.init_upstream_aasist_weights(model)
    for param in model.parameters():
        assert torch.isfinite(param).all()

    crop = train_aasist_la.crop_or_pad_waveform(np.ones(1000, dtype=np.float32), is_train=False)
    assert crop.shape == (64600,)

    tdcf = train_aasist_la.compute_min_tdcf([0.05, 0.1], [0.9, 0.95])
    assert tdcf >= 0.0

    atk_eers = train_aasist_la.compute_eer_by_attack(
        [
            AntiSpoofTrial("u1", "s1", 0.05, False, "bonafide"),
            AntiSpoofTrial("u2", "s1", 0.10, False, "bonafide"),
            AntiSpoofTrial("u3", "s2", 0.92, True, "A07"),
            AntiSpoofTrial("u4", "s3", 0.40, True, "A17"),
        ]
    )
    assert set(atk_eers.keys()) == {"A07", "A17"}

    la_root = tmp_path / "asvspoof2019_la"
    proto_dir = la_root / "ASVspoof2019_LA_cm_protocols"
    proto_dir.mkdir(parents=True, exist_ok=True)
    split_specs = [
        ("train", "ASVspoof2019_LA_train", "ASVspoof2019.LA.cm.train.trn.txt"),
        ("dev", "ASVspoof2019_LA_dev", "ASVspoof2019.LA.cm.dev.trl.txt"),
        ("eval", "ASVspoof2019_LA_eval", "ASVspoof2019.LA.cm.eval.trl.txt"),
    ]
    for sname, dir_name, p_name in split_specs:
        audio_dir = la_root / dir_name / "wav"
        _write_synthetic_wav(audio_dir / f"{sname}_b1.wav", 180.0, duration_s=1.0)
        _write_synthetic_wav(audio_dir / f"{sname}_s1.wav", 510.0, duration_s=1.0)
        atk = "A07" if sname == "eval" else "A01"
        (proto_dir / p_name).write_text(
            f"SPK1 {sname}_b1 - - bonafide\nSPK2 {sname}_s1 - {atk} spoof\n",
            encoding="utf-8",
        )

    audit = prepare_manifests.audit_asvspoof2019_la(la_root)
    assert audit["status"] == "AVAILABLE"
    assert audit["file_counts"] == {"train": 2, "dev": 2, "eval": 2}

    ckpt_dir = tmp_path / "ckpts"
    rep1 = train_aasist_la.train_and_evaluate_la(
        la_root=la_root,
        output_dir=ckpt_dir,
        arch="compact",
        max_epochs=1,
        batch_size=2,
        seed=42,
        device_str="cpu",
        smoke=True,
        run_eval_once=True,
    )
    assert rep1["status"] == "SMOKE_COMPLETED"
    assert rep1["epochs_completed"] == 1
    assert "A07" in rep1["la_eval"]["eer_by_attack"]  # type: ignore[index]

    rep2 = train_aasist_la.train_and_evaluate_la(
        la_root=la_root,
        output_dir=ckpt_dir,
        arch="compact",
        max_epochs=2,
        batch_size=2,
        seed=42,
        device_str="cpu",
        resume=True,
        smoke=True,
        run_eval_once=True,
    )
    assert rep2["epochs_completed"] == 2
    assert rep2["df_cross_domain"]["status"] == "TBD"  # type: ignore[index]


def test_url_calibration_helpers_and_placeholder_flag() -> None:
    clf = UrlLexicalClassifier()
    assert clf.config.is_placeholder is True

    X = np.array([[1.0, 0.0], [1.0, 0.1], [1.0, 1.0], [1.0, 0.9]], dtype=np.float64)
    y = np.array([0.0, 0.0, 1.0, 1.0], dtype=np.float64)
    w = _fit_logistic(X, y, steps=300)
    probs = 1.0 / (1.0 + np.exp(-np.clip(X @ w, -30.0, 30.0)))
    assert _ece(probs, y) < 0.2
