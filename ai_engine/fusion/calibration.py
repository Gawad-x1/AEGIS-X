"""Versioned threshold calibration interface for baseline risk fusion (AX-107)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, model_validator
import yaml

from ai_engine.fusion.schemas import EventType


def _default_modality_weights() -> dict[EventType, float]:
    return {
        EventType.AUDIO_ANTI_SPOOF: 0.40,
        EventType.URL_INSPECTION: 0.35,
        EventType.SPEAKER_VERIFICATION: 0.25,
        EventType.CHALLENGE_LIVENESS: 0.20,
        EventType.PLATFORM_SECURITY: 0.10,
        EventType.AUDIO_QUALITY: 0.05,
        EventType.USER_STEP_UP: 0.15,
        EventType.SYSTEM_DIAGNOSTIC: 0.0,
    }


class CalibrationConfig(BaseModel):
    """Versioned calibration thresholds and modality weights."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    calibration_id: str = Field(default="baseline-policy-v1", min_length=1)
    calibration_version: str = Field(default="1.0.0", min_length=1)
    threshold_source: str = Field(
        default="initial-policy-placeholder-not-dataset-calibrated",
        min_length=1,
    )
    calibrated_at_utc: datetime = Field(
        default_factory=lambda: datetime(2026, 11, 26, 0, 0, 0, tzinfo=timezone.utc)
    )
    dataset_reference: str = Field(default="TBD-pending-validation-dataset")
    is_placeholder: bool = True

    medium_threshold: float = Field(default=0.35, gt=0.0, lt=1.0)
    high_threshold: float = Field(default=0.65, gt=0.0, lt=1.0)
    critical_threshold: float = Field(default=0.85, gt=0.0, le=1.0)

    spoof_hard_floor: float = Field(default=0.75, gt=0.0, le=1.0)
    cross_modal_trigger: float = Field(default=0.50, gt=0.0, le=1.0)
    cross_modal_boost: float = Field(default=0.15, ge=0.0, le=0.5)

    modality_weights: dict[EventType, float] = Field(default_factory=_default_modality_weights)

    @model_validator(mode="after")
    def _validate_threshold_ordering(self) -> CalibrationConfig:
        if not (self.medium_threshold < self.high_threshold < self.critical_threshold):
            raise ValueError(
                "Thresholds must strictly increase: "
                "medium_threshold < high_threshold < critical_threshold."
            )
        for event_type, weight in self.modality_weights.items():
            if weight < 0.0:
                raise ValueError(f"Weight for {event_type.value} must be non-negative.")
        return self


def load_calibration_config(path: str | Path) -> CalibrationConfig:
    """Load and validate a CalibrationConfig from a JSON or YAML file."""
    file_path = Path(path)
    raw_text = file_path.read_text(encoding="utf-8")
    if file_path.suffix.lower() in {".yaml", ".yml"}:
        data = yaml.safe_load(raw_text)
    else:
        data = json.loads(raw_text)
    if not isinstance(data, dict):
        raise ValueError("Calibration file must decode to a mapping.")
    return CalibrationConfig.model_validate(data)
