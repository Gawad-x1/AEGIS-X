"""Explicit consented multi-utterance voice enrollment workflow (AX-302)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum

import numpy as np
from pydantic import BaseModel, ConfigDict, Field

from ai_engine.audio.preprocessing import (
    AudioContractError,
    AudioDecoderAdapter,
    AudioFormat,
    AudioQualityAnalyzer,
    CanonicalAudioPreprocessor,
)
from ai_engine.audio.speaker_verification.ecapa_tdnn import EcapaTdnnEmbedder
from ai_engine.audio.speaker_verification.template import VoiceTemplate, build_voice_template
from ai_engine.fusion.schemas import QualityStatus


class EnrollmentStatus(StrEnum):
    ENROLLED = "ENROLLED"
    CONSENT_REQUIRED = "CONSENT_REQUIRED"
    MODEL_UNAVAILABLE = "MODEL_UNAVAILABLE"
    INSUFFICIENT_QUALITY_SAMPLES = "INSUFFICIENT_QUALITY_SAMPLES"
    SESSION_DIVERSITY_REQUIRED = "SESSION_DIVERSITY_REQUIRED"
    PHRASE_DIVERSITY_REQUIRED = "PHRASE_DIVERSITY_REQUIRED"


class EnrollmentPolicy(BaseModel):
    """Policy governing multi-session, multi-phrase consented enrollment."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    min_utterances: int = Field(default=3, ge=1)
    min_sessions: int = Field(default=2, ge=1)
    min_distinct_phrases: int = Field(default=2, ge=1)
    require_explicit_consent: bool = True
    accepted_quality_statuses: tuple[QualityStatus, ...] = (QualityStatus.OK,)


@dataclass(frozen=True)
class EnrollmentSampleInput:
    """Single user-recorded sample submitted for enrollment (not persisted)."""

    sample_id: str
    audio_bytes: bytes
    session_id: str
    phrase_id: str
    audio_format: AudioFormat | None = None
    pcm_sample_rate_hz: int | None = None
    pcm_channels: int | None = None


@dataclass(frozen=True)
class SampleRejection:
    """Reason a specific utterance was excluded during enrollment."""

    sample_id: str
    reason: str
    quality_status: QualityStatus


@dataclass(frozen=True)
class EnrollmentOutcome:
    """Result of running the enrollment workflow."""

    status: EnrollmentStatus
    template: VoiceTemplate | None
    accepted_sample_ids: tuple[str, ...]
    rejected_samples: tuple[SampleRejection, ...]
    explanation: str


class VoiceEnrollmentWorkflow:
    """Validates consent, quality, session diversity, and extracts embeddings."""

    def __init__(
        self,
        *,
        embedder: EcapaTdnnEmbedder,
        decoder: AudioDecoderAdapter | None = None,
        preprocessor: CanonicalAudioPreprocessor | None = None,
        quality_analyzer: AudioQualityAnalyzer | None = None,
        policy: EnrollmentPolicy | None = None,
    ) -> None:
        self._embedder = embedder
        self._decoder = decoder or AudioDecoderAdapter()
        self._preprocessor = preprocessor or CanonicalAudioPreprocessor()
        self._quality = quality_analyzer or AudioQualityAnalyzer()
        self._policy = policy or EnrollmentPolicy()

    def enroll(
        self,
        *,
        template_id: str,
        consent_granted: bool,
        consent_granted_at_utc: datetime | None,
        samples: list[EnrollmentSampleInput],
        now_utc: datetime | None = None,
    ) -> EnrollmentOutcome:
        """Process enrollment utterances without retaining raw audio."""
        if self._policy.require_explicit_consent and (
            not consent_granted or consent_granted_at_utc is None
        ):
            return EnrollmentOutcome(
                status=EnrollmentStatus.CONSENT_REQUIRED,
                template=None,
                accepted_sample_ids=(),
                rejected_samples=(),
                explanation="Explicit user consent and timestamp are required before enrollment.",
            )

        if not self._embedder.is_available:
            return EnrollmentOutcome(
                status=EnrollmentStatus.MODEL_UNAVAILABLE,
                template=None,
                accepted_sample_ids=(),
                rejected_samples=(),
                explanation=self._embedder.load_error
                or "ECAPA-TDNN model checkpoint is unavailable; cannot enroll.",
            )

        accepted_ids: list[str] = []
        accepted_embeddings: list[np.ndarray] = []
        accepted_sessions: set[str] = set()
        accepted_phrases: set[str] = set()
        rejected: list[SampleRejection] = []

        for sample in samples:
            try:
                decoded = self._decoder.decode_bytes(
                    sample.audio_bytes,
                    audio_format=sample.audio_format,
                    pcm_sample_rate_hz=sample.pcm_sample_rate_hz,
                    pcm_channels=sample.pcm_channels,
                )
                canonical = self._preprocessor.preprocess(decoded)
                quality_report = self._quality.analyze(canonical)
            except AudioContractError as exc:
                rejected.append(
                    SampleRejection(
                        sample_id=sample.sample_id,
                        reason=f"Decode/contract failure: {exc.error_code.value}",
                        quality_status=QualityStatus.UNSUPPORTED_FORMAT,
                    )
                )
                continue

            if quality_report.quality_status not in self._policy.accepted_quality_statuses:
                rejected.append(
                    SampleRejection(
                        sample_id=sample.sample_id,
                        reason=(
                            f"Audio quality '{quality_report.quality_status.value}' rejected: "
                            f"{', '.join(quality_report.warnings)}"
                        ),
                        quality_status=quality_report.quality_status,
                    )
                )
                continue

            extraction = self._embedder.extract_embedding(canonical.waveform)
            if not extraction.available or extraction.embedding is None:
                return EnrollmentOutcome(
                    status=EnrollmentStatus.MODEL_UNAVAILABLE,
                    template=None,
                    accepted_sample_ids=tuple(accepted_ids),
                    rejected_samples=tuple(rejected),
                    explanation=extraction.failure_reason or "Embedding extraction unavailable.",
                )

            accepted_ids.append(sample.sample_id)
            accepted_embeddings.append(extraction.embedding)
            accepted_sessions.add(sample.session_id.strip())
            accepted_phrases.add(sample.phrase_id.strip())

        if len(accepted_embeddings) < self._policy.min_utterances:
            return EnrollmentOutcome(
                status=EnrollmentStatus.INSUFFICIENT_QUALITY_SAMPLES,
                template=None,
                accepted_sample_ids=tuple(accepted_ids),
                rejected_samples=tuple(rejected),
                explanation=(
                    f"Accepted {len(accepted_embeddings)} quality utterances, "
                    f"but {self._policy.min_utterances} required."
                ),
            )

        if len(accepted_sessions) < self._policy.min_sessions:
            return EnrollmentOutcome(
                status=EnrollmentStatus.SESSION_DIVERSITY_REQUIRED,
                template=None,
                accepted_sample_ids=tuple(accepted_ids),
                rejected_samples=tuple(rejected),
                explanation=(
                    f"Accepted utterances span {len(accepted_sessions)} session(s), "
                    f"but {self._policy.min_sessions} sessions required."
                ),
            )

        if len(accepted_phrases) < self._policy.min_distinct_phrases:
            return EnrollmentOutcome(
                status=EnrollmentStatus.PHRASE_DIVERSITY_REQUIRED,
                template=None,
                accepted_sample_ids=tuple(accepted_ids),
                rejected_samples=tuple(rejected),
                explanation=(
                    f"Accepted utterances cover {len(accepted_phrases)} phrase(s), "
                    f"but {self._policy.min_distinct_phrases} distinct phrases required."
                ),
            )

        assert consent_granted_at_utc is not None
        template = build_voice_template(
            template_id=template_id,
            model_id=self._embedder.provenance.model_id,
            model_version=self._embedder.provenance.model_version,
            embeddings=accepted_embeddings,
            session_ids=accepted_sessions,
            phrase_ids=accepted_phrases,
            consent_granted_at_utc=consent_granted_at_utc,
            now_utc=now_utc or datetime.now(timezone.utc),
        )
        return EnrollmentOutcome(
            status=EnrollmentStatus.ENROLLED,
            template=template,
            accepted_sample_ids=tuple(accepted_ids),
            rejected_samples=tuple(rejected),
            explanation=(
                f"Enrolled template '{template_id}' from {template.utterance_count} utterances "
                f"across {template.session_count} session(s); raw audio discarded."
            ),
        )
