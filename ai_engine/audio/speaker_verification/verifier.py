"""Speaker verification service implementing all explicit verification states (AX-307)."""

from __future__ import annotations

from datetime import datetime, timezone
import uuid

import numpy as np
import torch

from ai_engine.audio.preprocessing import (
    AudioContractError,
    AudioDecoderAdapter,
    AudioFormat,
    AudioQualityAnalyzer,
    CanonicalAudio,
    CanonicalAudioPreprocessor,
)
from ai_engine.audio.speaker_verification.calibration import SpeakerCalibrationProfile
from ai_engine.audio.speaker_verification.ecapa_tdnn import EcapaTdnnEmbedder
from ai_engine.audio.speaker_verification.scoring import SpeakerScorer
from ai_engine.audio.speaker_verification.storage import EncryptedTemplateStore
from ai_engine.audio.speaker_verification.template import VoiceTemplate
from ai_engine.contracts import SpeakerVerificationResult
from ai_engine.fusion.schemas import (
    EventStatus,
    EventType,
    PrivacyClassification,
    QualityStatus,
    SecurityEvent,
)


class EcapaSpeakerVerifier:
    """Verifies user voice recordings against encrypted templates using ECAPA-TDNN."""

    def __init__(
        self,
        *,
        embedder: EcapaTdnnEmbedder,
        template_store: EncryptedTemplateStore,
        calibration: SpeakerCalibrationProfile | None = None,
        scorer: SpeakerScorer | None = None,
        decoder: AudioDecoderAdapter | None = None,
        preprocessor: CanonicalAudioPreprocessor | None = None,
        quality_analyzer: AudioQualityAnalyzer | None = None,
        short_utterance_seconds: float = 1.5,
    ) -> None:
        self._embedder = embedder
        self._template_store = template_store
        self._calibration = calibration or SpeakerCalibrationProfile.uncalibrated_placeholder()
        self._scorer = scorer or SpeakerScorer()
        self._decoder = decoder or AudioDecoderAdapter()
        self._preprocessor = preprocessor or CanonicalAudioPreprocessor()
        self._quality = quality_analyzer or AudioQualityAnalyzer()
        self._short_utterance_seconds = max(0.5, float(short_utterance_seconds))

    def verify(
        self,
        waveform_mono_16khz: list[float] | np.ndarray | torch.Tensor,
        enrolled_template_id: str,
    ) -> SpeakerVerificationResult:
        """Verify pre-extracted 16 kHz mono float32 waveform (SpeakerVerifier protocol)."""
        if not self._embedder.is_available:
            return SpeakerVerificationResult(
                status=EventStatus.MODEL_UNAVAILABLE,
                similarity_score=None,
                threshold_applied=None,
                calibration_id=self._calibration.calibration_id,
                quality_status=QualityStatus.UNKNOWN,
                model_version="unavailable",
                explanation=self._embedder.load_error
                or "ECAPA-TDNN checkpoint is missing or unverified; returning MODEL_UNAVAILABLE.",
                speaker_state="MODEL_UNAVAILABLE",
                calibrated_confidence=None,
            )

        arr = np.asarray(waveform_mono_16khz, dtype=np.float32)
        if arr.ndim == 1:
            arr = arr[np.newaxis, :]
        if arr.ndim != 2 or arr.shape[0] != 1 or arr.shape[1] == 0 or not np.all(np.isfinite(arr)):
            return SpeakerVerificationResult(
                status=EventStatus.INSUFFICIENT_AUDIO,
                similarity_score=None,
                threshold_applied=None,
                calibration_id=self._calibration.calibration_id,
                quality_status=QualityStatus.UNSUPPORTED_FORMAT,
                model_version=self._embedder.provenance.model_version,
                explanation="Invalid, non-finite, or empty mono 16 kHz waveform provided.",
                speaker_state="INSUFFICIENT_AUDIO",
                calibrated_confidence=None,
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
        return self._verify_canonical(canon, enrolled_template_id)

    def verify_audio_bytes(
        self,
        audio_bytes: bytes,
        enrolled_template_id: str,
        *,
        audio_format: AudioFormat | None = None,
        pcm_sample_rate_hz: int | None = None,
        pcm_channels: int | None = None,
    ) -> SpeakerVerificationResult:
        """Decode, preprocess, check quality, and run ECAPA-TDNN verification."""
        if not self._embedder.is_available:
            return SpeakerVerificationResult(
                status=EventStatus.MODEL_UNAVAILABLE,
                similarity_score=None,
                threshold_applied=None,
                calibration_id=self._calibration.calibration_id,
                quality_status=QualityStatus.UNKNOWN,
                model_version="unavailable",
                explanation=self._embedder.load_error
                or "ECAPA-TDNN checkpoint is missing or unverified; returning MODEL_UNAVAILABLE.",
                speaker_state="MODEL_UNAVAILABLE",
                calibrated_confidence=None,
            )

        try:
            decoded = self._decoder.decode_bytes(
                audio_bytes,
                audio_format=audio_format,
                pcm_sample_rate_hz=pcm_sample_rate_hz,
                pcm_channels=pcm_channels,
                enforce_duration_bounds=False,
            )
            canon = self._preprocessor.preprocess(decoded)
        except AudioContractError as exc:
            return SpeakerVerificationResult(
                status=EventStatus.INSUFFICIENT_AUDIO,
                similarity_score=None,
                threshold_applied=None,
                calibration_id=self._calibration.calibration_id,
                quality_status=QualityStatus.UNSUPPORTED_FORMAT,
                model_version=self._embedder.provenance.model_version,
                explanation=f"Audio could not be decoded for verification: {exc.error_code.value}.",
                speaker_state="INSUFFICIENT_AUDIO",
                calibrated_confidence=None,
            )

        return self._verify_canonical(canon, enrolled_template_id)

    def _verify_canonical(
        self, canon: CanonicalAudio, enrolled_template_id: str
    ) -> SpeakerVerificationResult:
        quality_report = self._quality.analyze(canon)
        if quality_report.quality_status != QualityStatus.OK:
            return SpeakerVerificationResult(
                status=EventStatus.INSUFFICIENT_AUDIO,
                similarity_score=None,
                threshold_applied=None,
                calibration_id=self._calibration.calibration_id,
                quality_status=quality_report.quality_status,
                model_version=self._embedder.provenance.model_version,
                explanation=(
                    f"Audio quality check failed ({quality_report.quality_status.value}): "
                    f"{', '.join(quality_report.warnings)}."
                ),
                speaker_state="INSUFFICIENT_AUDIO",
                calibrated_confidence=None,
            )

        template: VoiceTemplate | None = self._template_store.load_template(enrolled_template_id)
        if template is None:
            return SpeakerVerificationResult(
                status=EventStatus.UNCERTAIN,
                similarity_score=None,
                threshold_applied=None,
                calibration_id=self._calibration.calibration_id,
                quality_status=quality_report.quality_status,
                model_version=self._embedder.provenance.model_version,
                explanation=f"No enrolled voice template found for '{enrolled_template_id}'.",
                speaker_state="ENROLLMENT_REQUIRED",
                calibrated_confidence=None,
            )

        if template.model_version != self._embedder.provenance.model_version:
            return SpeakerVerificationResult(
                status=EventStatus.UNCERTAIN,
                similarity_score=None,
                threshold_applied=None,
                calibration_id=self._calibration.calibration_id,
                quality_status=quality_report.quality_status,
                model_version=self._embedder.provenance.model_version,
                explanation=(
                    f"Template model_version '{template.model_version}' differs from loaded "
                    f"model '{self._embedder.provenance.model_version}'; re-enrollment required."
                ),
                speaker_state="ENROLLMENT_REQUIRED",
                calibrated_confidence=None,
            )

        extraction = self._embedder.extract_embedding(canon.waveform)
        if not extraction.available or extraction.embedding is None:
            return SpeakerVerificationResult(
                status=EventStatus.MODEL_UNAVAILABLE,
                similarity_score=None,
                threshold_applied=None,
                calibration_id=self._calibration.calibration_id,
                quality_status=quality_report.quality_status,
                model_version="unavailable",
                explanation=extraction.failure_reason or "ECAPA-TDNN model unavailable.",
                speaker_state="MODEL_UNAVAILABLE",
                calibrated_confidence=None,
            )

        similarity = self._scorer.score(template.as_numpy(), extraction.embedding)
        accept_thr = self._calibration.accept_threshold
        uncertain_low = self._calibration.uncertain_low_threshold
        duration_factor = min(1.0, canon.duration_seconds / 2.0)

        if similarity >= accept_thr:
            status = EventStatus.MATCH
            spk_state = "MATCH"
            raw_conf = 0.5 + 0.5 * min(1.0, (similarity - accept_thr) / max(1e-6, 1.0 - accept_thr))
            cal_conf = round(raw_conf * (0.75 + 0.25 * duration_factor), 6)
            explanation = (
                f"Cosine similarity {similarity:.4f} >= accept threshold {accept_thr:.4f} "
                f"(calibration={self._calibration.calibration_id}). "
                "Identity match does not imply liveness or anti-spoof clearance."
            )
        elif similarity >= uncertain_low:
            status = EventStatus.UNCERTAIN
            spk_state = "UNCERTAIN"
            cal_conf = round(0.5 * duration_factor, 6)
            explanation = (
                f"Cosine similarity {similarity:.4f} falls in uncertain band "
                f"[{uncertain_low:.4f}, {accept_thr:.4f}); retry or step-up recommended."
            )
        else:
            status = EventStatus.NON_MATCH
            spk_state = "NO_MATCH"
            raw_conf = 0.5 + 0.5 * min(1.0, (uncertain_low - similarity) / max(1e-6, uncertain_low + 1.0))
            cal_conf = round(raw_conf * (0.75 + 0.25 * duration_factor), 6)
            explanation = (
                f"Cosine similarity {similarity:.4f} < uncertain lower bound {uncertain_low:.4f} "
                f"(calibration={self._calibration.calibration_id})."
            )

        return SpeakerVerificationResult(
            status=status,
            similarity_score=round(similarity, 6),
            threshold_applied=accept_thr,
            calibration_id=self._calibration.calibration_id,
            quality_status=quality_report.quality_status,
            model_version=extraction.model_version,
            explanation=explanation,
            speaker_state=spk_state,
            calibrated_confidence=cal_conf,
        )

    def to_security_event(
        self,
        result: SpeakerVerificationResult,
        *,
        correlation_id: str | None = None,
        event_time_utc: datetime | None = None,
        evidence_reference: str | None = None,
    ) -> SecurityEvent:
        """Convert a SpeakerVerificationResult into a privacy-safe canonical SecurityEvent."""
        ts = (event_time_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now = datetime.now(timezone.utc)

        if result.status in {EventStatus.MODEL_UNAVAILABLE, EventStatus.INSUFFICIENT_AUDIO}:
            risk_score: float | None = None
            confidence: float | None = None
        elif result.status == EventStatus.MATCH and result.similarity_score is not None:
            norm_sim = max(0.0, min(1.0, 0.5 * (result.similarity_score + 1.0)))
            risk_score = round(1.0 - norm_sim, 6)
            confidence = result.calibrated_confidence or round(norm_sim, 6)
        elif result.status == EventStatus.NON_MATCH and result.similarity_score is not None:
            norm_sim = max(0.0, min(1.0, 0.5 * (result.similarity_score + 1.0)))
            risk_score = round(1.0 - norm_sim, 6)
            confidence = result.calibrated_confidence or round(1.0 - norm_sim, 6)
        else:
            risk_score = 0.45 if result.speaker_state == "ENROLLMENT_REQUIRED" else 0.5
            confidence = result.calibrated_confidence if result.calibrated_confidence is not None else 0.5

        return SecurityEvent(
            event_id=f"spk-{uuid.uuid4().hex[:12]}",
            event_type=EventType.SPEAKER_VERIFICATION,
            source_module="ecapa_tdnn",
            event_time_utc=ts,
            ingest_time_utc=now,
            confidence=confidence,
            risk_score=risk_score,
            model_version=result.model_version,
            status=result.status,
            quality_status=result.quality_status,
            evidence_reference=evidence_reference or f"spk-cal-{result.calibration_id}",
            privacy_classification=PrivacyClassification.PSEUDONYMIZED_RISK,
            correlation_id=correlation_id,
            attributes={
                "calibration_id": result.calibration_id,
                "threshold_applied": result.threshold_applied,
                "similarity_score": result.similarity_score,
                "speaker_state": result.speaker_state,
                "calibrated_confidence": result.calibrated_confidence,
            },
        )
