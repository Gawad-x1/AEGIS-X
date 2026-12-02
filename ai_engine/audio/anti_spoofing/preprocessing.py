"""Versioned anti-spoofing protocol preprocessing and training-only augmentations (AX-402)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

import numpy as np
from pydantic import BaseModel, ConfigDict, Field
import torch

from ai_engine.audio.preprocessing.preprocessor import CanonicalAudio


class AntiSpoofPreprocessConfig(BaseModel):
    """Protocol-specific framing configuration for AASIST / RawNet2."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    config_version: str = Field(default="antispoof-pre-1.0.0", min_length=1)
    sample_rate_hz: int = Field(default=16000)
    target_num_samples: int = Field(default=64600, ge=16000)  # ~4.0375s at 16 kHz
    short_utterance_policy: Literal["tile_repeat", "zero_pad"] = "tile_repeat"
    long_utterance_policy: Literal["center_crop", "head_crop"] = "center_crop"
    remove_dc_offset: bool = True


@dataclass(frozen=True)
class AntiSpoofFrameTensor:
    """Fixed-length tensor ready for AASIST or RawNet2 forward pass."""

    waveform: torch.Tensor  # shape: (1, target_num_samples), float32
    original_num_frames: int
    framing_policy_applied: str
    config_version: str


class AntiSpoofPreprocessor:
    """Applies reproducible fixed-length framing per AASIST/RawNet2 protocol."""

    def __init__(self, config: AntiSpoofPreprocessConfig | None = None) -> None:
        self._config = config or AntiSpoofPreprocessConfig()

    @property
    def config(self) -> AntiSpoofPreprocessConfig:
        return self._config

    def prepare_tensor(self, audio: CanonicalAudio | torch.Tensor | np.ndarray) -> AntiSpoofFrameTensor:
        """Format mono 16 kHz audio into exact (1, target_num_samples) float32 tensor."""
        if isinstance(audio, CanonicalAudio):
            if audio.sample_rate_hz != self._config.sample_rate_hz:
                raise ValueError(
                    f"Expected {self._config.sample_rate_hz} Hz, got {audio.sample_rate_hz} Hz."
                )
            wav = audio.waveform
        elif isinstance(audio, torch.Tensor):
            wav = audio
        else:
            wav = torch.as_tensor(audio, dtype=torch.float32)

        if wav.ndim == 1:
            wav = wav.unsqueeze(0)
        if wav.ndim != 2 or wav.shape[0] != 1:
            raise ValueError(f"Expected mono shape (1, N); got {tuple(wav.shape)}.")
        if wav.shape[1] <= 0:
            raise ValueError("Cannot prepare empty waveform for anti-spoofing.")
        if not torch.all(torch.isfinite(wav)):
            raise ValueError("Waveform contains NaN or Inf values.")

        wav = wav.to(dtype=torch.float32)
        if self._config.remove_dc_offset:
            wav = wav - wav.mean(dim=1, keepdim=True)

        orig_len = int(wav.shape[1])
        target_len = self._config.target_num_samples

        if orig_len == target_len:
            framed = wav
            policy_note = "exact_length"
        elif orig_len < target_len:
            if self._config.short_utterance_policy == "tile_repeat":
                repeats = (target_len // orig_len) + 1
                framed = wav.repeat(1, repeats)[:, :target_len]
                policy_note = f"tile_repeated_{orig_len}_to_{target_len}"
            else:
                pad_amt = target_len - orig_len
                framed = torch.nn.functional.pad(wav, (0, pad_amt), mode="constant", value=0.0)
                policy_note = f"zero_padded_{orig_len}_to_{target_len}"
        else:
            if self._config.long_utterance_policy == "center_crop":
                start = (orig_len - target_len) // 2
                framed = wav[:, start : start + target_len]
                policy_note = f"center_cropped_{orig_len}_to_{target_len}"
            else:
                framed = wav[:, :target_len]
                policy_note = f"head_cropped_{orig_len}_to_{target_len}"

        return AntiSpoofFrameTensor(
            waveform=framed.contiguous(),
            original_num_frames=orig_len,
            framing_policy_applied=policy_note,
            config_version=self._config.config_version,
        )


def apply_training_augmentation(
    waveform: torch.Tensor,
    *,
    rng: np.random.Generator,
    gain_db_range: tuple[float, float] = (-3.0, 3.0),
    noise_snr_db_range: tuple[float, float] = (18.0, 35.0),
) -> torch.Tensor:
    """Deterministic seed-controlled waveform augmentation for training splits ONLY."""
    arr = waveform.detach().cpu().numpy().astype(np.float32, copy=True)
    gain_db = float(rng.uniform(*gain_db_range))
    arr = arr * (10.0 ** (gain_db / 20.0))

    sig_power = float(np.mean(np.square(arr)))
    if sig_power > 1e-12:
        snr_db = float(rng.uniform(*noise_snr_db_range))
        noise_power = sig_power / (10.0 ** (snr_db / 10.0))
        noise = rng.normal(0.0, np.sqrt(noise_power), size=arr.shape).astype(np.float32)
        arr = arr + noise

    arr = np.clip(arr, -1.0, 1.0)
    return torch.from_numpy(np.ascontiguousarray(arr, dtype=np.float32))
