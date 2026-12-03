"""Anti-spoofing inference adapters for AASIST and RawNet2 (AX-406)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
import uuid

import numpy as np
from pydantic import BaseModel, ConfigDict, Field
import torch
import torch.nn.functional as F

from ai_engine.audio.anti_spoofing.aasist import AASISTModel
from ai_engine.audio.anti_spoofing.aasist_upstream import UpstreamAASISTModel
from ai_engine.audio.anti_spoofing.preprocessing import (
    AntiSpoofPreprocessConfig,
    AntiSpoofPreprocessor,
)
from ai_engine.audio.anti_spoofing.rawnet2 import RawNet2Model
from ai_engine.audio.preprocessing import (
    AudioContractError,
    AudioDecoderAdapter,
    AudioFormat,
    AudioQualityAnalyzer,
    CanonicalAudio,
    CanonicalAudioPreprocessor,
)
from ai_engine.audio.speaker_verification.provenance import compute_file_sha256
from ai_engine.contracts import AntiSpoofResult
from ai_engine.fusion.schemas import (
    EventStatus,
    EventType,
    PrivacyClassification,
    QualityStatus,
    SecurityEvent,
)


class AntiSpoofProvenance(BaseModel):
    """Checkpoint provenance and calibration metadata for anti-spoofing models."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    model_id: str = Field(default="aegis-aasist-v1", min_length=1)
    model_version: str = Field(default="unavailable", min_length=1)
    architecture: Literal["aasist", "aasist_upstream", "rawnet2"] = "aasist"
    upstream_source: str = Field(default="clovaai/aasist")
    license_spdx: str = Field(default="MIT")
    expected_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    spoof_threshold: float = Field(default=0.50, gt=0.0, lt=1.0)
    uncertain_margin: float = Field(default=0.10, ge=0.0, lt=0.5)
    supported_categories: tuple[str, ...] = ("synthetic_tts", "voice_conversion")
    limitations: tuple[str, ...] = (
        "Evaluates synthetic/presentation patterns within training distribution only.",
        "Out-of-domain unseen vocoders, languages, and heavy codecs degrade detection.",
    )


class BaseAntiSpoofDetector:
    """Shared checkpoint verification, quality gating, and inference wrapper."""

    def __init__(
        self,
        *,
        checkpoint_path: str | Path | None = None,
        provenance: AntiSpoofProvenance | None = None,
        preprocess_config: AntiSpoofPreprocessConfig | None = None,
        device: str = "cpu",
        model_kwargs: dict[str, object] | None = None,
    ) -> None:
        self._provenance = provenance or AntiSpoofProvenance()
        self._device = torch.device(device)
        self._model_kwargs = dict(model_kwargs or {})
        self._decoder = AudioDecoderAdapter()
        self._canonical_pre = CanonicalAudioPreprocessor()
        self._spoof_pre = AntiSpoofPreprocessor(preprocess_config)
        self._quality = AudioQualityAnalyzer()
        self._model: torch.nn.Module | None = None
        self._load_error: str | None = None
        self._loaded_sha256: str | None = None

        if checkpoint_path is not None:
            self.load_checkpoint(checkpoint_path)
        else:
            self._load_error = f"No {self._provenance.architecture.upper()} checkpoint provided."

    @property
    def is_available(self) -> bool:
        return self._model is not None

    @property
    def provenance(self) -> AntiSpoofProvenance:
        return self._provenance

    @property
    def load_error(self) -> str | None:
        return self._load_error

    @property
    def loaded_sha256(self) -> str | None:
        return self._loaded_sha256

    def load_checkpoint(self, checkpoint_path: str | Path) -> bool:
        path = Path(checkpoint_path)
        if not path.exists() or not path.is_file():
            self._model = None
            self._load_error = f"Checkpoint file not found: {path}"
            self._loaded_sha256 = None
            return False

        actual_sha = compute_file_sha256(path)
        if (
            self._provenance.expected_sha256 is not None
            and actual_sha.lower() != self._provenance.expected_sha256.lower()
        ):
            self._model = None
            self._load_error = (
                f"SHA-256 mismatch: expected {self._provenance.expected_sha256}, got {actual_sha}."
            )
            self._loaded_sha256 = None
            return False

        try:
            payload = torch.load(path, map_location=self._device, weights_only=True)
            state_dict = (
                payload["state_dict"]
                if isinstance(payload, dict) and "state_dict" in payload
                else payload
            )
            model = self._build_model(state_dict)
            model.load_state_dict(state_dict, strict=True)
            model.eval()
        except Exception as exc:
            self._model = None
            self._load_error = f"Failed to load {self._provenance.architecture} checkpoint: {exc}"
            self._loaded_sha256 = None
            return False

        self._model = model
        self._load_error = None
        self._loaded_sha256 = actual_sha
        return True

    def _build_model(self, state_dict: object = None) -> torch.nn.Module:
        if self._provenance.architecture == "rawnet2":
            return RawNet2Model(**self._model_kwargs).to(self._device)  # type: ignore[arg-type]
        is_upstream = self._provenance.architecture == "aasist_upstream" or (
            isinstance(state_dict, dict)
            and "pos_S" in state_dict
            and "first_bn.weight" in state_dict
        )
        if is_upstream:
            return UpstreamAASISTModel().to(self._device)
        return AASISTModel(**self._model_kwargs).to(self._device)  # type: ignore[arg-type]

    def predict(self, waveform_mono_16khz: list[float] | np.ndarray | torch.Tensor) -> AntiSpoofResult:
        """Score a 16 kHz mono float32 waveform (AntiSpoofDetector protocol)."""
        if self._model is None:
            return AntiSpoofResult(
                status=EventStatus.MODEL_UNAVAILABLE,
                spoof_score=None,
                model_version="unavailable",
                supported_categories=self._provenance.supported_categories,
                quality_warnings=(),
                explanation=self._load_error
                or f"{self._provenance.architecture.upper()} checkpoint missing; returning MODEL_UNAVAILABLE.",
            )

        arr = np.asarray(waveform_mono_16khz, dtype=np.float32)
        if arr.ndim == 1:
            arr = arr[np.newaxis, :]
        if arr.ndim != 2 or arr.shape[0] != 1 or arr.shape[1] == 0:
            return AntiSpoofResult(
                status=EventStatus.INSUFFICIENT_AUDIO,
                spoof_score=None,
                model_version=self._provenance.model_version,
                supported_categories=self._provenance.supported_categories,
                quality_warnings=("INVALID_WAVEFORM_SHAPE",),
                explanation="Invalid or empty mono 16 kHz waveform.",
            )

        canon = CanonicalAudio(
            waveform=torch.from_numpy(np.ascontiguousarray(arr, dtype=np.float32)),
            sample_rate_hz=16000,
            channels=1,
            num_frames=int(arr.shape[1]),
            duration_seconds=arr.shape[1] / 16000.0,
            original_metadata={"was_clipped_in_source": False},
            operations_applied=("direct_16k_mono_input",),
            resampling_clipping_detected=False,
        )
        return self._predict_canonical(canon)

    def predict_audio_bytes(
        self,
        audio_bytes: bytes,
        *,
        audio_format: AudioFormat | None = None,
        pcm_sample_rate_hz: int | None = None,
        pcm_channels: int | None = None,
    ) -> AntiSpoofResult:
        """Decode, preprocess, check quality, and run anti-spoof inference."""
        if self._model is None:
            return AntiSpoofResult(
                status=EventStatus.MODEL_UNAVAILABLE,
                spoof_score=None,
                model_version="unavailable",
                supported_categories=self._provenance.supported_categories,
                quality_warnings=(),
                explanation=self._load_error
                or f"{self._provenance.architecture.upper()} checkpoint missing; returning MODEL_UNAVAILABLE.",
            )

        try:
            decoded = self._decoder.decode_bytes(
                audio_bytes,
                audio_format=audio_format,
                pcm_sample_rate_hz=pcm_sample_rate_hz,
                pcm_channels=pcm_channels,
                enforce_duration_bounds=False,
            )
            canon = self._canonical_pre.preprocess(decoded)
        except AudioContractError as exc:
            return AntiSpoofResult(
                status=EventStatus.INSUFFICIENT_AUDIO,
                spoof_score=None,
                model_version=self._provenance.model_version,
                supported_categories=self._provenance.supported_categories,
                quality_warnings=(exc.error_code.value,),
                explanation=f"Audio decoding failed: {exc.error_code.value}",
            )

        return self._predict_canonical(canon)

    def _predict_canonical(self, canon: CanonicalAudio) -> AntiSpoofResult:
        assert self._model is not None
        quality_report = self._quality.analyze(canon)
        warnings = list(quality_report.warnings)
        if quality_report.quality_status in {
            QualityStatus.TOO_SHORT,
            QualityStatus.SILENCE,
            QualityStatus.UNSUPPORTED_FORMAT,
        }:
            return AntiSpoofResult(
                status=EventStatus.INSUFFICIENT_AUDIO,
                spoof_score=None,
                model_version=self._provenance.model_version,
                supported_categories=self._provenance.supported_categories,
                quality_warnings=tuple(warnings) or (quality_report.quality_status.value,),
                explanation=(
                    f"Audio unusable for anti-spoofing ({quality_report.quality_status.value})."
                ),
            )

        framed = self._spoof_pre.prepare_tensor(canon)
        with torch.inference_mode():
            logits = self._model(framed.waveform.to(self._device))
            logits_np = logits.squeeze(0).detach().cpu().numpy()
            if (
                logits_np.ndim != 1
                or logits_np.size < 2
                or not bool(np.all(np.isfinite(logits_np)))
            ):
                warnings.append("INVALID_MODEL_OUTPUT")
                return AntiSpoofResult(
                    status=EventStatus.UNCERTAIN,
                    spoof_score=None,
                    model_version=self._provenance.model_version,
                    supported_categories=self._provenance.supported_categories,
                    quality_warnings=tuple(warnings),
                    explanation="Anti-spoofing model emitted non-finite or malformed logits; returning UNCERTAIN.",
                    calibrated_confidence=None,
                )
            probs = F.softmax(logits, dim=-1).squeeze(0).detach().cpu().numpy()

        if not bool(np.all(np.isfinite(probs))) or probs.size < 2:
            warnings.append("INVALID_MODEL_OUTPUT")
            return AntiSpoofResult(
                status=EventStatus.UNCERTAIN,
                spoof_score=None,
                model_version=self._provenance.model_version,
                supported_categories=self._provenance.supported_categories,
                quality_warnings=tuple(warnings),
                explanation="Anti-spoofing probabilities were non-finite; returning UNCERTAIN.",
                calibrated_confidence=None,
            )

        # Index 0 = bonafide, Index 1 = spoof
        spoof_score = float(np.clip(probs[1], 0.0, 1.0))
        thr = self._provenance.spoof_threshold
        margin = self._provenance.uncertain_margin

        if quality_report.quality_status != QualityStatus.OK:
            warnings.append(f"QUALITY_DEGRADED:{quality_report.quality_status.value}")
            margin = min(0.40, margin + 0.05)

        quality_factor = 1.0 if quality_report.quality_status == QualityStatus.OK else 0.75
        cal_conf = round(float(max(spoof_score, 1.0 - spoof_score)) * quality_factor, 6)

        if spoof_score >= thr + margin:
            status = EventStatus.SPOOF_SUSPECTED
            note = f"Spoof probability {spoof_score:.4f} exceeds threshold {thr:.4f}."
        elif spoof_score <= max(0.0, thr - margin):
            status = EventStatus.GENUINE
            note = (
                f"Spoof probability {spoof_score:.4f} below threshold {thr:.4f}; "
                "does not guarantee detection of unseen attack families."
            )
        else:
            status = EventStatus.UNCERTAIN
            note = (
                f"Spoof probability {spoof_score:.4f} falls in uncertain band around {thr:.4f}."
            )

        return AntiSpoofResult(
            status=status,
            spoof_score=round(spoof_score, 6),
            model_version=self._provenance.model_version,
            supported_categories=self._provenance.supported_categories,
            quality_warnings=tuple(warnings),
            explanation=note,
            calibrated_confidence=cal_conf,
        )

    def to_security_event(
        self,
        result: AntiSpoofResult,
        *,
        correlation_id: str | None = None,
        event_time_utc: datetime | None = None,
        evidence_reference: str | None = None,
    ) -> SecurityEvent:
        """Convert an AntiSpoofResult into a canonical privacy-safe SecurityEvent."""
        ts = (event_time_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now = datetime.now(timezone.utc)

        if result.status in {EventStatus.MODEL_UNAVAILABLE, EventStatus.INSUFFICIENT_AUDIO}:
            risk_score: float | None = None
            confidence: float | None = None
            quality_status = (
                QualityStatus.UNKNOWN
                if result.status == EventStatus.MODEL_UNAVAILABLE
                else QualityStatus.DEGRADED
            )
        elif result.spoof_score is None:
            risk_score = 0.5
            confidence = None
            quality_status = (
                QualityStatus.DEGRADED if result.quality_warnings else QualityStatus.OK
            )
        else:
            risk_score = round(result.spoof_score, 6)
            confidence = result.calibrated_confidence or round(
                max(result.spoof_score, 1.0 - result.spoof_score), 6
            )
            quality_status = (
                QualityStatus.DEGRADED if result.quality_warnings else QualityStatus.OK
            )

        return SecurityEvent(
            event_id=f"spoof-{uuid.uuid4().hex[:12]}",
            event_type=EventType.AUDIO_ANTI_SPOOF,
            source_module=self._provenance.architecture,
            event_time_utc=ts,
            ingest_time_utc=now,
            confidence=confidence,
            risk_score=risk_score,
            model_version=result.model_version,
            status=result.status,
            quality_status=quality_status,
            evidence_reference=evidence_reference or f"{self._provenance.architecture}-eval",
            privacy_classification=PrivacyClassification.PSEUDONYMIZED_RISK,
            correlation_id=correlation_id,
            attributes={
                "supported_categories": list(result.supported_categories),
                "quality_warnings": list(result.quality_warnings),
            },
        )


class AasistSpoofDetector(BaseAntiSpoofDetector):
    """Primary AASIST audio anti-spoofing adapter."""


class RawNet2SpoofDetector(BaseAntiSpoofDetector):
    """Comparative RawNet2 anti-spoofing baseline adapter."""

    def __init__(
        self,
        *,
        checkpoint_path: str | Path | None = None,
        provenance: AntiSpoofProvenance | None = None,
        preprocess_config: AntiSpoofPreprocessConfig | None = None,
        device: str = "cpu",
        model_kwargs: dict[str, object] | None = None,
    ) -> None:
        prov = provenance or AntiSpoofProvenance(
            model_id="aegis-rawnet2-baseline",
            architecture="rawnet2",
            upstream_source="clovaai/aasist (RawNet2 baseline)",
        )
        super().__init__(
            checkpoint_path=checkpoint_path,
            provenance=prov,
            preprocess_config=preprocess_config,
            device=device,
            model_kwargs=model_kwargs,
        )
