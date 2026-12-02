"""Held-out speaker verification threshold calibration (AX-306)."""

from __future__ import annotations

from datetime import datetime, timezone

import numpy as np
from pydantic import BaseModel, ConfigDict, Field, model_validator


class SpeakerCalibrationProfile(BaseModel):
    """Versioned calibration profile for speaker verification decisions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    calibration_id: str = Field(min_length=1)
    calibration_version: str = Field(default="1.0.0", min_length=1)
    dataset_protocol: str = Field(min_length=1)
    calibrated_at_utc: datetime
    accept_threshold: float = Field(ge=-1.0, le=1.0)
    uncertain_low_threshold: float = Field(ge=-1.0, le=1.0)
    validation_eer: float | None = Field(default=None, ge=0.0, le=1.0)
    validation_far_at_accept: float | None = Field(default=None, ge=0.0, le=1.0)
    validation_frr_at_accept: float | None = Field(default=None, ge=0.0, le=1.0)
    is_placeholder: bool = False

    @model_validator(mode="after")
    def _validate_band(self) -> SpeakerCalibrationProfile:
        if self.uncertain_low_threshold > self.accept_threshold:
            raise ValueError("uncertain_low_threshold cannot exceed accept_threshold.")
        return self

    @classmethod
    def uncalibrated_placeholder(cls) -> SpeakerCalibrationProfile:
        """Explicitly labelled placeholder profile used only prior to validation calibration."""
        return cls(
            calibration_id="uncalibrated-placeholder-v0",
            calibration_version="0.0.0",
            dataset_protocol="NONE-uncalibrated-placeholder",
            calibrated_at_utc=datetime(2026, 11, 26, 0, 0, 0, tzinfo=timezone.utc),
            accept_threshold=0.50,
            uncertain_low_threshold=0.35,
            validation_eer=None,
            validation_far_at_accept=None,
            validation_frr_at_accept=None,
            is_placeholder=True,
        )


class SpeakerThresholdCalibrator:
    """Calibrates acceptance and uncertainty thresholds from held-out validation trials."""

    def calibrate_from_scores(
        self,
        *,
        genuine_scores: list[float] | np.ndarray,
        impostor_scores: list[float] | np.ndarray,
        calibration_id: str,
        dataset_protocol: str,
        target_far: float | None = None,
        uncertainty_margin: float = 0.05,
        now_utc: datetime | None = None,
    ) -> SpeakerCalibrationProfile:
        """Compute EER / target-FAR threshold and uncertainty band on validation scores."""
        gen = np.asarray(genuine_scores, dtype=np.float64).reshape(-1)
        imp = np.asarray(impostor_scores, dtype=np.float64).reshape(-1)
        if gen.size < 2 or imp.size < 2:
            raise ValueError("Need at least 2 genuine and 2 impostor validation trials.")
        if uncertainty_margin < 0.0:
            raise ValueError("uncertainty_margin must be non-negative.")

        candidates = np.unique(np.concatenate([gen, imp]))
        fars = np.array([float(np.mean(imp >= t)) for t in candidates], dtype=np.float64)
        frrs = np.array([float(np.mean(gen < t)) for t in candidates], dtype=np.float64)

        eer_idx = int(np.argmin(np.abs(fars - frrs)))
        eer = float(0.5 * (fars[eer_idx] + frrs[eer_idx]))

        if target_far is not None:
            if not (0.0 <= target_far <= 1.0):
                raise ValueError("target_far must be in [0.0, 1.0].")
            eligible = np.where(fars <= target_far)[0]
            chosen_idx = int(eligible[0]) if eligible.size > 0 else int(np.argmax(candidates))
        else:
            chosen_idx = eer_idx

        accept_thr = float(candidates[chosen_idx])
        uncertain_low = max(-1.0, accept_thr - uncertainty_margin)

        return SpeakerCalibrationProfile(
            calibration_id=calibration_id,
            calibration_version="1.0.0",
            dataset_protocol=dataset_protocol,
            calibrated_at_utc=(now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc),
            accept_threshold=round(accept_thr, 6),
            uncertain_low_threshold=round(uncertain_low, 6),
            validation_eer=round(eer, 6),
            validation_far_at_accept=round(float(fars[chosen_idx]), 6),
            validation_frr_at_accept=round(float(frrs[chosen_idx]), 6),
            is_placeholder=False,
        )
