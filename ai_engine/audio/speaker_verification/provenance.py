"""Model provenance and checkpoint integrity verification for ECAPA-TDNN (AX-301)."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field


class ModelProvenanceRecord(BaseModel):
    """Documents origin, license, hash, and input contract of an ECAPA-TDNN checkpoint."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    model_id: str = Field(default="aegis-ecapa-tdnn-192", min_length=1)
    model_version: str = Field(default="unavailable", min_length=1)
    architecture: str = Field(default="ECAPA-TDNN (C=512, D=192)")
    upstream_source: str = Field(default="speechbrain/spkrec-ecapa-voxceleb")
    license_spdx: str = Field(default="Apache-2.0")
    expected_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    input_sample_rate_hz: int = Field(default=16000)
    input_channels: int = Field(default=1)
    embedding_dim: int = Field(default=192, gt=0)
    is_production_pretrained: bool = False
    limitations: tuple[str, ...] = (
        "Measures speaker timbre similarity only; does not detect synthetic spoofing or replay.",
        "Degrades under severe noise, clipping, channel mismatch, or <1.0s duration.",
    )


@dataclass(frozen=True)
class CheckpointVerificationResult:
    """Result of verifying a checkpoint file before loading weights."""

    is_valid: bool
    checkpoint_path: Path | None
    actual_sha256: str | None
    failure_reason: str | None


def compute_file_sha256(path: Path) -> str:
    """Compute hex SHA-256 digest of a file in streaming chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def verify_checkpoint_integrity(
    checkpoint_path: str | Path | None,
    provenance: ModelProvenanceRecord,
) -> CheckpointVerificationResult:
    """Verify checkpoint existence and optional expected SHA-256 hash."""
    if checkpoint_path is None:
        return CheckpointVerificationResult(
            is_valid=False,
            checkpoint_path=None,
            actual_sha256=None,
            failure_reason="No checkpoint path configured.",
        )

    path = Path(checkpoint_path)
    if not path.exists() or not path.is_file():
        return CheckpointVerificationResult(
            is_valid=False,
            checkpoint_path=path,
            actual_sha256=None,
            failure_reason=f"Checkpoint file not found: {path}",
        )

    actual_hash = compute_file_sha256(path)
    if (
        provenance.expected_sha256 is not None
        and actual_hash.lower() != provenance.expected_sha256.lower()
    ):
        return CheckpointVerificationResult(
            is_valid=False,
            checkpoint_path=path,
            actual_sha256=actual_hash,
            failure_reason=(
                f"SHA-256 mismatch: expected {provenance.expected_sha256}, got {actual_hash}."
            ),
        )

    return CheckpointVerificationResult(
        is_valid=True,
        checkpoint_path=path,
        actual_sha256=actual_hash,
        failure_reason=None,
    )
