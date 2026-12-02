"""Deterministic versioned voice template creation (AX-304)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import math

import numpy as np
from pydantic import BaseModel, ConfigDict, Field, field_validator

TEMPLATE_SCHEMA_VERSION = "1.0.0"


class VoiceTemplate(BaseModel):
    """Minimal biometric template stored encrypted at rest (no raw audio)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    template_id: str = Field(min_length=1, max_length=128)
    template_version: str = Field(default=TEMPLATE_SCHEMA_VERSION)
    model_id: str = Field(min_length=1)
    model_version: str = Field(min_length=1)
    embedding_dim: int = Field(gt=0)
    embedding_vector: list[float]
    utterance_count: int = Field(ge=1)
    session_count: int = Field(ge=1)
    distinct_phrase_count: int = Field(ge=1)
    intra_speaker_consistency_mean: float = Field(ge=-1.0, le=1.0)
    created_at_utc: datetime
    updated_at_utc: datetime
    consent_granted_at_utc: datetime

    @field_validator("template_version")
    @classmethod
    def _check_version(cls, value: str) -> str:
        if value != TEMPLATE_SCHEMA_VERSION:
            raise ValueError(f"Unsupported template_version: {value}")
        return value

    @field_validator("embedding_vector")
    @classmethod
    def _check_finite_unit_vector(cls, value: list[float]) -> list[float]:
        if not value:
            raise ValueError("embedding_vector cannot be empty.")
        if not all(math.isfinite(x) for x in value):
            raise ValueError("embedding_vector contains non-finite values.")
        norm = math.sqrt(sum(x * x for x in value))
        if norm <= 1e-6:
            raise ValueError("embedding_vector norm must be non-zero.")
        return value

    def as_numpy(self) -> np.ndarray:
        return np.asarray(self.embedding_vector, dtype=np.float32)


def build_voice_template(
    *,
    template_id: str,
    model_id: str,
    model_version: str,
    embeddings: list[np.ndarray],
    session_ids: set[str],
    phrase_ids: set[str],
    consent_granted_at_utc: datetime,
    now_utc: datetime | None = None,
) -> VoiceTemplate:
    """Deterministically aggregate L2-normalized utterance embeddings into a centroid template."""
    if not embeddings:
        raise ValueError("At least one embedding is required to create a VoiceTemplate.")

    dim = int(embeddings[0].shape[0])
    normalized_rows: list[np.ndarray] = []
    for emb in embeddings:
        arr = np.asarray(emb, dtype=np.float64).reshape(-1)
        if arr.shape[0] != dim:
            raise ValueError(f"Inconsistent embedding dimensions: expected {dim}, got {arr.shape[0]}.")
        if not np.all(np.isfinite(arr)):
            raise ValueError("Embedding contains NaN or Inf values.")
        norm = float(np.linalg.norm(arr))
        if norm <= 1e-8:
            raise ValueError("Cannot aggregate zero-norm embedding.")
        normalized_rows.append(arr / norm)

    stacked = np.stack(normalized_rows, axis=0)
    centroid = np.mean(stacked, axis=0)
    centroid_norm = float(np.linalg.norm(centroid))
    if centroid_norm <= 1e-8:
        raise ValueError("Aggregated centroid collapsed to zero norm.")
    unit_centroid = (centroid / centroid_norm).astype(np.float32)

    if len(normalized_rows) > 1:
        sim_matrix = stacked @ stacked.T
        upper_indices = np.triu_indices(len(normalized_rows), k=1)
        consistency = float(np.mean(sim_matrix[upper_indices]))
    else:
        consistency = 1.0

    ts = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    consent_ts = consent_granted_at_utc.astimezone(timezone.utc)

    return VoiceTemplate(
        template_id=template_id,
        template_version=TEMPLATE_SCHEMA_VERSION,
        model_id=model_id,
        model_version=model_version,
        embedding_dim=dim,
        embedding_vector=[float(x) for x in unit_centroid.tolist()],
        utterance_count=len(normalized_rows),
        session_count=max(1, len(session_ids)),
        distinct_phrase_count=max(1, len(phrase_ids)),
        intra_speaker_consistency_mean=float(np.clip(consistency, -1.0, 1.0)),
        created_at_utc=ts,
        updated_at_utc=ts,
        consent_granted_at_utc=consent_ts,
    )


def generate_pseudonymous_template_id(seed_label: str) -> str:
    """Derive a non-PII template identifier."""
    digest = hashlib.sha256(seed_label.encode("utf-8")).hexdigest()[:16]
    return f"vp-{digest}"
