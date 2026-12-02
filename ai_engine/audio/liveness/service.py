"""Challenge-response liveness evaluation service (AX-504)."""

from __future__ import annotations

from datetime import datetime, timezone
import uuid

import numpy as np
import torch

from ai_engine.audio.liveness.asr import AsrEngine, UnavailableAsrEngine
from ai_engine.audio.liveness.challenge import ChallengeGenerator, ChallengeStatus
from ai_engine.audio.liveness.matcher import ChallengeMatcher
from ai_engine.audio.preprocessing import AudioQualityAnalyzer, CanonicalAudio
from ai_engine.contracts import LivenessChallengeResult
from ai_engine.fusion.schemas import (
    EventStatus,
    EventType,
    PrivacyClassification,
    QualityStatus,
    SecurityEvent,
)

LIVENESS_LIMITATIONS_NOTE = (
    "Challenge-response mitigates simple prerecorded replay, but it is NOT "
    "cryptographic proof of human liveness and cannot defeat real-time voice conversion or synthesis."
)


class ChallengeLivenessService:
    """Evaluates spoken challenge responses with strict quality & ASR availability gates."""

    def __init__(
        self,
        *,
        challenge_generator: ChallengeGenerator | None = None,
        asr_engine: AsrEngine | None = None,
        matcher: ChallengeMatcher | None = None,
        quality_analyzer: AudioQualityAnalyzer | None = None,
    ) -> None:
        self._challenges = challenge_generator or ChallengeGenerator()
        self._asr = asr_engine or UnavailableAsrEngine()
        self._matcher = matcher or ChallengeMatcher()
        self._quality = quality_analyzer or AudioQualityAnalyzer()

    @property
    def challenges(self) -> ChallengeGenerator:
        return self._challenges

    def evaluate(
        self,
        *,
        challenge_id: str,
        waveform_mono_16khz: np.ndarray | torch.Tensor,
        now_utc: datetime | None = None,
    ) -> LivenessChallengeResult:
        """Evaluate audio against an active challenge without emitting false passes."""
        now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        rec = self._challenges.get(challenge_id, now_utc=now)
        if rec is None:
            return LivenessChallengeResult(
                challenge_id=challenge_id,
                status=EventStatus.FAILED,
                confidence=None,
                expires_at_utc=now,
                limitations_note=LIVENESS_LIMITATIONS_NOTE,
                explanation=f"Unknown challenge_id '{challenge_id}'.",
            )

        if rec.status == ChallengeStatus.EXPIRED:
            return LivenessChallengeResult(
                challenge_id=challenge_id,
                status=EventStatus.EXPIRED,
                confidence=None,
                expires_at_utc=rec.expires_at_utc,
                limitations_note=LIVENESS_LIMITATIONS_NOTE,
                explanation="Challenge phrase expired before verification completed.",
            )

        if rec.status in {ChallengeStatus.CONSUMED, ChallengeStatus.EXHAUSTED}:
            return LivenessChallengeResult(
                challenge_id=challenge_id,
                status=EventStatus.FAILED,
                confidence=None,
                expires_at_utc=rec.expires_at_utc,
                limitations_note=LIVENESS_LIMITATIONS_NOTE,
                explanation=f"Challenge '{challenge_id}' cannot be reused (status={rec.status.value}).",
            )

        tensor = (
            waveform_mono_16khz
            if isinstance(waveform_mono_16khz, torch.Tensor)
            else torch.as_tensor(waveform_mono_16khz, dtype=torch.float32)
        )
        if tensor.ndim == 1:
            tensor = tensor.unsqueeze(0)
        if tensor.ndim != 2 or tensor.shape[0] != 1 or tensor.shape[1] == 0:
            return LivenessChallengeResult(
                challenge_id=challenge_id,
                status=EventStatus.UNCERTAIN,
                confidence=None,
                expires_at_utc=rec.expires_at_utc,
                limitations_note=LIVENESS_LIMITATIONS_NOTE,
                explanation="Invalid or empty waveform; cannot verify challenge response.",
            )

        canon = CanonicalAudio(
            waveform=tensor.to(dtype=torch.float32),
            sample_rate_hz=16000,
            channels=1,
            num_frames=int(tensor.shape[1]),
            duration_seconds=tensor.shape[1] / 16000.0,
            original_metadata={"was_clipped_in_source": False},
            operations_applied=("direct_16k_mono_input",),
            resampling_clipping_detected=False,
        )
        quality_report = self._quality.analyze(canon)
        if quality_report.quality_status != QualityStatus.OK:
            return LivenessChallengeResult(
                challenge_id=challenge_id,
                status=EventStatus.UNCERTAIN,
                confidence=None,
                expires_at_utc=rec.expires_at_utc,
                limitations_note=LIVENESS_LIMITATIONS_NOTE,
                explanation=(
                    f"Audio quality insufficient ({quality_report.quality_status.value}) "
                    "for challenge transcription."
                ),
            )

        arr = tensor.squeeze(0).detach().cpu().numpy()
        transcription = self._asr.transcribe(arr, expected_language=rec.language)
        if transcription.status in {EventStatus.MODEL_UNAVAILABLE, EventStatus.UNAVAILABLE}:
            return LivenessChallengeResult(
                challenge_id=challenge_id,
                status=EventStatus.UNAVAILABLE,
                confidence=None,
                expires_at_utc=rec.expires_at_utc,
                limitations_note=LIVENESS_LIMITATIONS_NOTE,
                explanation=transcription.failure_reason or "ASR transcription unavailable.",
            )

        match_res = self._matcher.match(
            expected_phrase=rec.phrase,
            observed_transcript=transcription.text,
            asr_confidence=transcription.confidence,
        )
        passed = match_res.status == EventStatus.PASSED
        if match_res.status in {EventStatus.PASSED, EventStatus.FAILED}:
            self._challenges.record_attempt(challenge_id, passed=passed, now_utc=now)

        combined_conf = (
            round(min(match_res.token_similarity, transcription.confidence or 0.0), 4)
            if transcription.confidence is not None
            else None
        )
        return LivenessChallengeResult(
            challenge_id=challenge_id,
            status=match_res.status,
            confidence=combined_conf,
            expires_at_utc=rec.expires_at_utc,
            limitations_note=LIVENESS_LIMITATIONS_NOTE,
            explanation=match_res.reason,
        )

    def to_security_event(
        self,
        result: LivenessChallengeResult,
        *,
        correlation_id: str | None = None,
        event_time_utc: datetime | None = None,
        model_version: str = "challenge-liveness-v1",
    ) -> SecurityEvent:
        """Convert LivenessChallengeResult to canonical SecurityEvent without secret transcripts."""
        ts = (event_time_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now = datetime.now(timezone.utc)

        if result.status in {EventStatus.UNAVAILABLE, EventStatus.MODEL_UNAVAILABLE}:
            risk_score: float | None = None
            confidence: float | None = None
            quality_status = QualityStatus.UNKNOWN
        elif result.status == EventStatus.PASSED:
            confidence = result.confidence if result.confidence is not None else 0.85
            risk_score = round(max(0.0, 1.0 - confidence), 4)
            quality_status = QualityStatus.OK
        elif result.status in {EventStatus.FAILED, EventStatus.EXPIRED}:
            confidence = result.confidence if result.confidence is not None else 0.80
            risk_score = 0.80
            quality_status = QualityStatus.OK
        else:
            confidence = 0.5
            risk_score = 0.5
            quality_status = QualityStatus.DEGRADED

        return SecurityEvent(
            event_id=f"live-{uuid.uuid4().hex[:12]}",
            event_type=EventType.CHALLENGE_LIVENESS,
            source_module="challenge_liveness",
            event_time_utc=ts,
            ingest_time_utc=now,
            confidence=confidence,
            risk_score=risk_score,
            model_version=model_version,
            status=result.status,
            quality_status=quality_status,
            evidence_reference=f"chg-ref-{result.challenge_id}",
            privacy_classification=PrivacyClassification.INTERNAL_METADATA,
            correlation_id=correlation_id,
            attributes={"challenge_id": result.challenge_id},
        )
