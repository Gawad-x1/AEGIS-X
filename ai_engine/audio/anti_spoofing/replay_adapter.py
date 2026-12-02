"""Experimental replay-specific acoustic analyzer (AX-407).

Strictly separated from AASIST synthetic-spoof detection and explicitly labelled
UNVALIDATED_EXPERIMENTAL unless backed by a validated replay corpus & model.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from ai_engine.fusion.schemas import EventStatus


@dataclass(frozen=True)
class ReplayAnalysisResult:
    """Output of the experimental replay signal analyzer."""

    status: EventStatus
    experimental_replay_indicator: float | None
    is_experimental: bool
    validation_status: str
    high_band_rolloff_ratio: float | None
    explanation: str


class ExperimentalReplayAnalyzer:
    """Computes acoustic high-band attenuation heuristics strictly as experimental telemetry."""

    def __init__(self, *, has_validated_replay_model: bool = False) -> None:
        self._has_validated_model = has_validated_replay_model

    def analyze(self, waveform_mono_16khz: np.ndarray, *, sample_rate_hz: int = 16000) -> ReplayAnalysisResult:
        """Analyze acoustic spectral roll-off without claiming validated replay classification."""
        arr = np.asarray(waveform_mono_16khz, dtype=np.float32).reshape(-1)
        if arr.size < 4096 or sample_rate_hz != 16000:
            return ReplayAnalysisResult(
                status=EventStatus.INSUFFICIENT_AUDIO,
                experimental_replay_indicator=None,
                is_experimental=True,
                validation_status="UNVALIDATED_EXPERIMENTAL",
                high_band_rolloff_ratio=None,
                explanation="Insufficient audio length or unsupported sample rate for replay heuristic.",
            )

        if not self._has_validated_model:
            # Compute descriptive acoustic indicator only; never emit a binary replay verdict.
            n_fft = min(arr.size, 8192)
            spec = np.square(np.abs(np.fft.rfft(arr[:n_fft] * np.hanning(n_fft))))
            freqs = np.fft.rfftfreq(n_fft, d=1.0 / sample_rate_hz)
            mid_energy = float(np.mean(spec[(freqs >= 300.0) & (freqs <= 3400.0)]) + 1e-12)
            high_energy = float(np.mean(spec[(freqs >= 5500.0) & (freqs <= 7800.0)]) + 1e-12)
            rolloff_ratio = float(high_energy / mid_energy)
            return ReplayAnalysisResult(
                status=EventStatus.UNCERTAIN,
                experimental_replay_indicator=None,
                is_experimental=True,
                validation_status="UNVALIDATED_EXPERIMENTAL",
                high_band_rolloff_ratio=round(rolloff_ratio, 6),
                explanation=(
                    "Replay analysis is experimental and unvalidated (no physical replay dataset "
                    "checkpoint loaded); returning UNCERTAIN without fabricating a replay score."
                ),
            )

        # Placeholder branch guarded by explicit flag; no fake replay model exists yet.
        return ReplayAnalysisResult(
            status=EventStatus.MODEL_UNAVAILABLE,
            experimental_replay_indicator=None,
            is_experimental=True,
            validation_status="MODEL_UNAVAILABLE",
            high_band_rolloff_ratio=None,
            explanation="Validated replay checkpoint is not loaded.",
        )
