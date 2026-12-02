"""Reproducible anti-spoofing training pipeline for AASIST and RawNet2 (AX-404 / AX-405)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import random
from typing import Literal

import numpy as np
from pydantic import BaseModel, ConfigDict, Field
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

from ai_engine.audio.anti_spoofing.aasist import AASISTModel
from ai_engine.audio.anti_spoofing.preprocessing import apply_training_augmentation
from ai_engine.audio.anti_spoofing.rawnet2 import RawNet2Model
from ai_engine.audio.speaker_verification.provenance import compute_file_sha256


class AntiSpoofTrainConfig(BaseModel):
    """Reproducible training configuration for AASIST or RawNet2."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    architecture: Literal["aasist", "rawnet2"] = "aasist"
    seed: int = Field(default=42, ge=0)
    epochs: int = Field(default=1, ge=1)
    batch_size: int = Field(default=8, ge=1)
    learning_rate: float = Field(default=1e-4, gt=0.0)
    weight_decay: float = Field(default=1e-4, ge=0.0)
    use_augmentation: bool = True
    device: str = "cpu"


@dataclass(frozen=True)
class TrainingRunSummary:
    """Recorded artifact paths, hashes, and per-epoch training/validation metrics."""

    architecture: str
    seed: int
    epochs: int
    checkpoint_path: str
    checkpoint_sha256: str
    log_path: str
    final_train_loss: float
    final_val_loss: float
    completed_at_utc: str


def set_deterministic_seed(seed: int) -> None:
    """Fix Python, NumPy, and PyTorch PRNG seeds for reproducibility."""
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)


def build_antispoof_model(
    architecture: Literal["aasist", "rawnet2"],
    *,
    model_kwargs: dict[str, object] | None = None,
) -> nn.Module:
    kwargs = dict(model_kwargs or {})
    if architecture == "rawnet2":
        return RawNet2Model(**kwargs)  # type: ignore[arg-type]
    return AASISTModel(**kwargs)  # type: ignore[arg-type]


def run_antispoof_training(
    *,
    config: AntiSpoofTrainConfig,
    train_waveforms: torch.Tensor,
    train_labels: torch.Tensor,
    val_waveforms: torch.Tensor,
    val_labels: torch.Tensor,
    output_dir: str | Path,
    model_kwargs: dict[str, object] | None = None,
) -> TrainingRunSummary:
    """Train AASIST or RawNet2 reproducibly and save verified checkpoint + logs."""
    set_deterministic_seed(config.seed)
    rng = np.random.default_rng(config.seed)
    device = torch.device(config.device)

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    model = build_antispoof_model(config.architecture, model_kwargs=model_kwargs).to(device)
    optimizer = torch.optim.AdamW(
        model.parameters(), lr=config.learning_rate, weight_decay=config.weight_decay
    )
    criterion = nn.CrossEntropyLoss()

    train_loader = DataLoader(
        TensorDataset(train_waveforms, train_labels),
        batch_size=config.batch_size,
        shuffle=True,
    )
    val_loader = DataLoader(
        TensorDataset(val_waveforms, val_labels),
        batch_size=config.batch_size,
        shuffle=False,
    )

    epoch_logs: list[dict[str, float | int]] = []
    final_train_loss = 0.0
    final_val_loss = 0.0

    for epoch in range(1, config.epochs + 1):
        model.train()
        train_loss_sum = 0.0
        train_count = 0
        for batch_x, batch_y in train_loader:
            if config.use_augmentation:
                aug_list = [
                    apply_training_augmentation(item, rng=rng) for item in batch_x
                ]
                batch_x = torch.stack(aug_list, dim=0)
            batch_x = batch_x.to(device)
            batch_y = batch_y.to(device)

            optimizer.zero_grad(set_to_none=True)
            logits = model(batch_x)
            loss = criterion(logits, batch_y)
            loss.backward()
            optimizer.step()

            bs = int(batch_x.shape[0])
            train_loss_sum += float(loss.item()) * bs
            train_count += bs

        final_train_loss = train_loss_sum / max(1, train_count)

        model.eval()
        val_loss_sum = 0.0
        val_count = 0
        with torch.inference_mode():
            for batch_x, batch_y in val_loader:
                logits = model(batch_x.to(device))
                loss = criterion(logits, batch_y.to(device))
                bs = int(batch_x.shape[0])
                val_loss_sum += float(loss.item()) * bs
                val_count += bs

        final_val_loss = val_loss_sum / max(1, val_count)
        epoch_logs.append(
            {
                "epoch": epoch,
                "train_loss": round(final_train_loss, 6),
                "val_loss": round(final_val_loss, 6),
            }
        )

    ckpt_path = out_dir / f"{config.architecture}_seed{config.seed}.pt"
    torch.save(model.state_dict(), ckpt_path)
    ckpt_sha = compute_file_sha256(ckpt_path)

    completed_at = datetime.now(timezone.utc).isoformat()
    log_path = out_dir / f"{config.architecture}_seed{config.seed}_log.json"
    summary = TrainingRunSummary(
        architecture=config.architecture,
        seed=config.seed,
        epochs=config.epochs,
        checkpoint_path=str(ckpt_path),
        checkpoint_sha256=ckpt_sha,
        log_path=str(log_path),
        final_train_loss=round(final_train_loss, 6),
        final_val_loss=round(final_val_loss, 6),
        completed_at_utc=completed_at,
    )
    log_payload = {
        "config": config.model_dump(mode="json"),
        "summary": asdict(summary),
        "epochs": epoch_logs,
    }
    log_path.write_text(json.dumps(log_payload, indent=2, sort_keys=True), encoding="utf-8")
    return summary
