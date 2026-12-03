"""Non-biometric audio quality analysis (AX-204).

Detects silence, clipping, low volume, low SNR, and too-short recordings
without fabricating speaker identity or anti-spoof scores.
"""

from __future__ import annotations

from datetime import datetime, timezone
import uuid

import numpy as np
from pydantic import BaseModel, ConfigDict, Field

from ai_engine.audio.preprocessing.preprocessor import CanonicalAudio
from ai_engine.contracts import AudioQualityReport
from ai_engine.fusion.schemas import (
    EventStatus,
    EventType,
    PrivacyClassification,
    QualityStatus,
    SecurityEvent,
)


class QualityThresholds(BaseModel):
    """Configurable signal-quality gate thresholds."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    min_duration_seconds: float = Field(default=1.0, gt=0.0)
    silence_rms_threshold: float = Field(default=1e-3, gt=0.0)
    low_volume_rms_threshold: float = Field(default=1e-2, gt=0.0)
    clipping_amplitude_threshold: float = Field(default=0.99, gt=0.0, le=1.0)
    max_clipping_ratio: float = Field(default=0.01, ge=0.0, le=1.0)
    min_snr_db: float = Field(default=10.0)
    frame_duration_ms: float = Field(default=25.0, gt=5.0)


class AudioQualityAnalyzer:
    """Evaluates signal quality independently of speaker/spoof models."""

    def __init__(self, thresholds: QualityThresholds | None = None) -> None:
        self._thresholds = thresholds or QualityThresholds()

    def analyze(self, audio: CanonicalAudio) -> AudioQualityReport:
        """Analyze canonical waveform and emit QualityStatus + warnings."""
        samples = audio.waveform.detach().cpu().numpy()
        mono = np.mean(samples, axis=0) if samples.shape[0] > 1 else samples[0]

        warnings: list[str] = []
        duration = audio.duration_seconds
        rms = float(np.sqrt(np.mean(np.square(mono, dtype=np.float64))))
        clipping_ratio = float(
            np.mean(np.abs(mono) >= self._thresholds.clipping_amplitude_threshold)
        )
        was_clipped_in_source = bool(audio.original_metadata.get("was_clipped_in_source", False))

        snr_db = self._estimate_frame_snr_db(mono, sample_rate_hz=audio.sample_rate_hz)
        silence_ratio = self._estimate_silence_ratio(
            mono, sample_rate_hz=audio.sample_rate_hz
        )

        # Evaluate checks in deterministic severity priority
        status = QualityStatus.OK

        if duration < self._thresholds.min_duration_seconds:
            warnings.append(
                f"TOO_SHORT:{duration:.2f}s<{self._thresholds.min_duration_seconds:.2f}s"
            )
            status = QualityStatus.TOO_SHORT

        if rms < self._thresholds.silence_rms_threshold:
            warnings.append(f"SILENCE:rms={rms:.6f}")
            if status == QualityStatus.OK:
                status = QualityStatus.SILENCE
        elif rms < self._thresholds.low_volume_rms_threshold:
            warnings.append(f"LOW_VOLUME:rms={rms:.6f}")
            if status == QualityStatus.OK:
                status = QualityStatus.DEGRADED

        if clipping_ratio > self._thresholds.max_clipping_ratio or (
            was_clipped_in_source and clipping_ratio > 0.0
        ):
            warnings.append(f"CLIPPING:ratio={clipping_ratio:.4f}")
            if status == QualityStatus.OK or status == QualityStatus.DEGRADED:
                status = QualityStatus.CLIPPING

        if (
            snr_db is not None
            and rms >= self._thresholds.silence_rms_threshold
            and snr_db < self._thresholds.min_snr_db
        ):
            warnings.append(f"LOW_SNR:snr_db={snr_db:.2f}")
            if status == QualityStatus.OK or status == QualityStatus.DEGRADED:
                status = QualityStatus.LOW_SNR

        if silence_ratio >= 0.85 and status == QualityStatus.OK:
            warnings.append(f"HIGH_SILENCE_RATIO:{silence_ratio:.3f}")
            status = QualityStatus.DEGRADED

        reasons = tuple(warnings) if status != QualityStatus.OK else ()

        return AudioQualityReport(
            quality_status=status,
            duration_seconds=duration,
            sample_rate_hz=audio.sample_rate_hz,
            channel_count=audio.channels,
            snr_db=snr_db,
            clipping_ratio=clipping_ratio,
            warnings=tuple(warnings),
            silence_ratio=round(silence_ratio, 6),
            insufficient_quality_reasons=reasons,
        )

    def _estimate_silence_ratio(self, mono: np.ndarray, *, sample_rate_hz: int) -> float:
        if mono.size == 0:
            return 1.0
        frame_len = max(1, int(sample_rate_hz * self._thresholds.frame_duration_ms / 1000.0))
        num_frames = mono.size // frame_len
        if num_frames == 0:
            frame_rms = float(np.sqrt(np.mean(np.square(mono, dtype=np.float64))))
            return 1.0 if frame_rms < self._thresholds.silence_rms_threshold else 0.0
        trimmed = mono[: num_frames * frame_len].reshape(num_frames, frame_len)
        frame_rms_arr = np.sqrt(np.mean(np.square(trimmed, dtype=np.float64), axis=1))
        return float(np.mean(frame_rms_arr < self._thresholds.silence_rms_threshold))

    def to_security_event(
        self,
        report: AudioQualityReport,
        *,
        correlation_id: str | None = None,
        event_time_utc: datetime | None = None,
        evidence_reference: str | None = None,
    ) -> SecurityEvent:
        """Convert AudioQualityReport into a privacy-safe canonical AUDIO_QUALITY event."""
        ts = (event_time_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now = datetime.now(timezone.utc)
        if report.quality_status == QualityStatus.OK:
            ev_status = EventStatus.AVAILABLE
            risk_score: float | None = 0.0
            conf: float | None = 1.0
        elif report.quality_status in {
            QualityStatus.DEGRADED,
            QualityStatus.LOW_SNR,
            QualityStatus.CLIPPING,
        }:
            ev_status = EventStatus.LIMITED
            risk_score = 0.35
            conf = 0.85
        else:
            ev_status = EventStatus.UNAVAILABLE
            risk_score = None
            conf = None

        return SecurityEvent(
            event_id=f"qual-{uuid.uuid4().hex[:12]}",
            event_type=EventType.AUDIO_QUALITY,
            source_module="audio_quality_analyzer",
            event_time_utc=ts,
            ingest_time_utc=now,
            confidence=conf,
            risk_score=risk_score,
            model_version="quality-gate-v2",
            status=ev_status,
            quality_status=report.quality_status,
            evidence_reference=evidence_reference or f"quality-{report.quality_status.value.lower()}",
            privacy_classification=PrivacyClassification.PSEUDONYMIZED_RISK,
            correlation_id=correlation_id,
            attributes={
                "duration_seconds": round(report.duration_seconds, 3),
                "sample_rate_hz": report.sample_rate_hz,
                "channel_count": report.channel_count,
                "clipping_ratio": round(report.clipping_ratio, 6),
                "silence_ratio": round(report.silence_ratio, 6),
                "snr_db": round(report.snr_db, 3) if report.snr_db is not None else None,
            },
        )

    def _estimate_frame_snr_db(self, mono: np.ndarray, *, sample_rate_hz: int) -> float | None:
        frame_len = max(1, int(sample_rate_hz * self._thresholds.frame_duration_ms / 1000.0))
        num_frames = mono.size // frame_len
        if num_frames < 4:
            return None

        trimmed = mono[: num_frames * frame_len].reshape(num_frames, frame_len)
        frame_energies = np.mean(np.square(trimmed, dtype=np.float64), axis=1)
        max_energy = float(np.max(frame_energies))
        if max_energy <= 1e-12:
            return None

        # Top 20% active frames vs bottom 20% background frames
        sorted_energies = np.sort(frame_energies)
        k = max(1, num_frames // 5)
        noise_energy = float(np.mean(sorted_energies[:k]))
        signal_energy = float(np.mean(sorted_energies[-k:]))

        if noise_energy <= 1e-12:
            # Near-digital-zero background floor -> clean high-SNR synthetic/studio signal
            return 60.0

        if signal_energy / noise_energy >= 2.5:
            ratio = max(1e-12, (signal_energy - noise_energy) / noise_energy)
            snr = 10.0 * np.log10(ratio)
            return float(round(snr, 3))

        # Stationary-envelope signal (no pauses, e.g. sustained vowel or continuous noise):
        # estimate broadband noise floor from median FFT bin power.
        n_fft = min(mono.size, 4096)
        segment = mono[:n_fft].astype(np.float64) * np.hanning(n_fft)
        power_spec = np.square(np.abs(np.fft.rfft(segment)))
        noise_bin = float(np.median(power_spec))
        mean_bin = float(np.mean(power_spec))
        if noise_bin <= 1e-15:
            return 60.0
        spectral_ratio = max(1e-12, (mean_bin - noise_bin) / noise_bin)
        snr = 10.0 * np.log10(spectral_ratio)
        return float(round(snr, 3))
