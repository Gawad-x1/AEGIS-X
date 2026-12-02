"""Unit tests for anti-spoof training, metrics, cross-domain eval, and quantization (AX-404..AX-410)."""

from __future__ import annotations

from pathlib import Path

import pytest
import torch

from ai_engine.audio.anti_spoofing import (
    AASISTModel,
    AntiSpoofTrial,
    RawNet2Model,
    compute_antispoof_metrics,
    evaluate_cross_domain,
)
from research.evaluation.antispoof_eval import evaluate_model_on_trials
from research.evaluation.model_benchmark import benchmark_model_quantization
from research.training.antispoof_train import AntiSpoofTrainConfig, run_antispoof_training


@pytest.mark.unit
def test_reproducible_training_and_shared_eval_between_aasist_and_rawnet2(
    tmp_path: Path,
) -> None:
    torch.manual_seed(12)
    train_x = torch.randn(4, 1, 16000, dtype=torch.float32) * 0.2
    train_y = torch.tensor([0, 1, 0, 1], dtype=torch.long)
    val_x = torch.randn(4, 1, 16000, dtype=torch.float32) * 0.2
    val_y = torch.tensor([0, 1, 0, 1], dtype=torch.long)

    aasist_kwargs = {"sinc_channels": 16, "encoder_channels": (8, 16, 16), "graph_dim": 16}
    rawnet_kwargs = {
        "sinc_channels": 16,
        "block_channels": (16, 16, 32, 32),
        "gru_hidden": 32,
        "fc_dim": 32,
    }

    sum_a = run_antispoof_training(
        config=AntiSpoofTrainConfig(architecture="aasist", seed=7, epochs=1, batch_size=2),
        train_waveforms=train_x,
        train_labels=train_y,
        val_waveforms=val_x,
        val_labels=val_y,
        output_dir=tmp_path / "runs",
        model_kwargs=aasist_kwargs,
    )
    sum_r = run_antispoof_training(
        config=AntiSpoofTrainConfig(architecture="rawnet2", seed=7, epochs=1, batch_size=2),
        train_waveforms=train_x,
        train_labels=train_y,
        val_waveforms=val_x,
        val_labels=val_y,
        output_dir=tmp_path / "runs",
        model_kwargs=rawnet_kwargs,
    )
    assert Path(sum_a.checkpoint_path).exists()
    assert Path(sum_a.log_path).exists()
    assert Path(sum_r.checkpoint_path).exists()

    # Load trained AASIST checkpoint and run shared evaluation pipeline
    eval_model = AASISTModel(**aasist_kwargs)
    eval_model.load_state_dict(torch.load(sum_a.checkpoint_path, weights_only=True))
    eval_report, cd_report = evaluate_model_on_trials(
        model=eval_model,
        waveforms=val_x,
        is_spoof_labels=[False, True, False, True],
        utterance_ids=["u1", "u2", "u3", "u4"],
        speaker_ids=["s1", "s2", "s3", "s4"],
        attack_ids=["bonafide", "A01", "bonafide", "A07"],
        domains=["in_domain", "in_domain", "unseen_codec", "unseen_codec"],
        codecs=["raw_pcm", "raw_pcm", "opus", "opus"],
        output_json_path=tmp_path / "eval.json",
    )
    assert (tmp_path / "eval.json").exists()
    assert 0.0 <= eval_report.eer <= 1.0
    assert "in_domain" in cd_report.domain_eers
    assert "unseen_codec" in cd_report.domain_eers


@pytest.mark.unit
def test_antispoof_metrics_apcer_bpcer_and_cross_domain_degradation() -> None:
    trials = [
        AntiSpoofTrial("u1", "s1", 0.10, False, "bonafide", "in_domain", "raw_pcm"),
        AntiSpoofTrial("u2", "s2", 0.20, False, "bonafide", "in_domain", "raw_pcm"),
        AntiSpoofTrial("u3", "s3", 0.85, True, "A01", "in_domain", "raw_pcm"),
        AntiSpoofTrial("u4", "s4", 0.90, True, "A02", "in_domain", "raw_pcm"),
        AntiSpoofTrial("u5", "s5", 0.60, False, "bonafide", "shifted_codec", "aac"),
        AntiSpoofTrial("u6", "s6", 0.40, True, "A10", "shifted_codec", "aac"),
    ]
    report = compute_antispoof_metrics(trials, applied_threshold=0.50)
    assert report.bpcer == pytest.approx(1.0 / 3.0, abs=1e-4)
    assert report.apcer_by_attack["A01"] == pytest.approx(0.0)
    assert report.apcer_by_attack["A10"] == pytest.approx(1.0)
    assert report.apcer_worst_attack == pytest.approx(1.0)
    assert report.acer == pytest.approx(0.5 * (1.0 + 1.0 / 3.0), abs=1e-4)

    cd = evaluate_cross_domain(trials, baseline_domain="in_domain", applied_threshold=0.50)
    assert cd.baseline_eer == pytest.approx(0.0)
    assert cd.eer_degradation_by_domain["shifted_codec"] > 0.0


@pytest.mark.unit
def test_model_optimization_benchmark_measures_fp32_vs_int8(tmp_path: Path) -> None:
    model = RawNet2Model(
        sinc_channels=16,
        block_channels=(16, 16, 32, 32),
        gru_hidden=32,
        fc_dim=32,
    )
    sample = torch.randn(1, 1, 16000, dtype=torch.float32) * 0.2
    bench = benchmark_model_quantization(
        model=model,
        sample_input=sample,
        model_name="rawnet2-test",
        runs=2,
        output_json_path=tmp_path / "bench.json",
    )
    assert (tmp_path / "bench.json").exists()
    assert bench.parameter_count > 0
    assert bench.fp32_size_mb > 0.0
    assert bench.int8_size_mb > 0.0
    assert bench.fp32_mean_latency_ms >= 0.0
    assert bench.max_logit_diff >= 0.0
