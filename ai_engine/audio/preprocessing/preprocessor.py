"""Canonical audio preprocessing with metadata preservation (AX-203)."""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Literal

import numpy as np
from pydantic import BaseModel, ConfigDict, Field
from scipy.signal import resample_poly
import torch
import torchaudio.functional as TAF

from ai_engine.audio.preprocessing.contract import AudioContractError, AudioErrorCode
from ai_engine.audio.preprocessing.decoder import DecodedAudio


class PreprocessingConfig(BaseModel):
    """Model-specific canonical preprocessing contract."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    target_sample_rate_hz: int = Field(default=16000, ge=8000, le=96000)
    target_channels: int = Field(default=1, ge=1, le=2)
    dc_offset_removal: bool = True
    peak_normalize: bool = False
    allow_silent_padding: bool = False
    resampler: Literal["scipy_resample_poly", "torchaudio_sinc"] = "scipy_resample_poly"


@dataclass(frozen=True)
class CanonicalAudio:
    """Canonical float32 tensor output with preserved source metadata and audit trail."""

    waveform: torch.Tensor  # shape: (channels, num_frames), dtype: torch.float32
    sample_rate_hz: int
    channels: int
    num_frames: int
    duration_seconds: float
    original_metadata: dict[str, object]
    operations_applied: tuple[str, ...]
    resampling_clipping_detected: bool


class CanonicalAudioPreprocessor:
    """Transforms decoded audio into a canonical tensor only where required."""

    def __init__(self, config: PreprocessingConfig | None = None) -> None:
        self._config = config or PreprocessingConfig()

    @property
    def config(self) -> PreprocessingConfig:
        return self._config

    def preprocess(self, decoded: DecodedAudio) -> CanonicalAudio:
        """Apply channel conversion, DC removal, and resampling only when needed."""
        arr = np.asarray(decoded.samples, dtype=np.float32)
        if arr.ndim != 2 or arr.shape[1] <= 0:
            raise AudioContractError(
                AudioErrorCode.EMPTY_RECORDING,
                "Cannot preprocess empty audio buffer.",
            )
        if not np.all(np.isfinite(arr)):
            raise AudioContractError(
                AudioErrorCode.NON_FINITE_SAMPLES,
                "Cannot preprocess non-finite audio samples.",
            )

        operations: list[str] = []
        working = arr.astype(np.float64, copy=True)

        # 1. Channel conversion only if source differs from target
        if working.shape[0] != self._config.target_channels:
            if self._config.target_channels == 1:
                working = np.mean(working, axis=0, keepdims=True)
                operations.append(f"downmixed_{arr.shape[0]}ch_to_mono_mean")
            elif working.shape[0] == 1 and self._config.target_channels == 2:
                working = np.repeat(working, 2, axis=0)
                operations.append("upmixed_mono_to_stereo_duplicate")
            else:
                raise AudioContractError(
                    AudioErrorCode.UNSUPPORTED_CHANNELS,
                    f"Cannot convert {working.shape[0]} channels to {self._config.target_channels}.",
                )

        # 2. Optional DC offset removal
        if self._config.dc_offset_removal:
            mean_val = np.mean(working, axis=1, keepdims=True)
            working = working - mean_val
            operations.append("dc_offset_removed")

        # 3. Resample only if source sample rate differs from target
        src_sr = decoded.original_sample_rate_hz
        dst_sr = self._config.target_sample_rate_hz
        if src_sr != dst_sr:
            if self._config.resampler == "scipy_resample_poly":
                gcd = math.gcd(src_sr, dst_sr)
                up = dst_sr // gcd
                down = src_sr // gcd
                resampled_channels = [
                    resample_poly(working[ch], up=up, down=down).astype(np.float64)
                    for ch in range(working.shape[0])
                ]
                working = np.stack(resampled_channels, axis=0)
                operations.append(f"resampled_{src_sr}_to_{dst_sr}_scipy_polyphase")
            else:
                tensor_in = torch.from_numpy(working.astype(np.float32))
                tensor_out = TAF.resample(tensor_in, orig_freq=src_sr, new_freq=dst_sr)
                working = tensor_out.numpy().astype(np.float64)
                operations.append(f"resampled_{src_sr}_to_{dst_sr}_torchaudio_sinc")

        # 4. Optional peak normalization (off by default to preserve energy cues)
        if self._config.peak_normalize:
            peak = float(np.max(np.abs(working)))
            if peak > 0.0:
                working = working / peak * 0.98
                operations.append("peak_normalized_0.98")

        resampling_clipping = bool(np.any(np.abs(working) > 1.0))
        if resampling_clipping:
            working = np.clip(working, -1.0, 1.0)
            operations.append("clamped_overshoot_to_unit_range")

        if not operations:
            operations.append("no_op_already_canonical")

        tensor = torch.from_numpy(np.ascontiguousarray(working, dtype=np.float32))
        num_frames = int(tensor.shape[1])
        duration_seconds = num_frames / float(dst_sr)

        original_metadata: dict[str, object] = {
            "original_sample_rate_hz": decoded.original_sample_rate_hz,
            "original_channels": decoded.original_channels,
            "original_num_frames": decoded.original_num_frames,
            "original_duration_seconds": decoded.original_duration_seconds,
            "original_format": decoded.original_format.value,
            "sample_width_bytes": decoded.sample_width_bytes,
            "decoder_backend": decoded.decoder_backend,
            "was_clipped_in_source": decoded.was_clipped_in_source,
            "silent_padding_applied": False,
        }

        return CanonicalAudio(
            waveform=tensor,
            sample_rate_hz=dst_sr,
            channels=int(tensor.shape[0]),
            num_frames=num_frames,
            duration_seconds=duration_seconds,
            original_metadata=original_metadata,
            operations_applied=tuple(operations),
            resampling_clipping_detected=resampling_clipping,
        )
