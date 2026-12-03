"""Advanced cross-branch Voice Security Assessment orchestrating independent audio engines (Phase 3)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
import uuid

import numpy as np

from ai_engine.audio.anti_spoofing.detector import BaseAntiSpoofDetector
from ai_engine.audio.anti_spoofing.replay_adapter import (
    ExperimentalReplayAnalyzer,
    ReplayAnalysisResult,
)
from ai_engine.audio.arabic import ArabicScamIndicatorAnalyzer, ScamIndicatorSeverity, ScamLinguisticReport
from ai_engine.audio.liveness import (
    ChallengeLivenessService,
    VoiceCombinedDecision,
    VoiceDecision,
    VoiceDecisionFusion,
)
from ai_engine.audio.preprocessing import (
    AudioContractError,
    AudioDecoderAdapter,
    AudioFormat,
    AudioQualityAnalyzer,
    CanonicalAudio,
    CanonicalAudioPreprocessor,
)
from ai_engine.audio.speaker_verification.enrollment import (
    EnrollmentOutcome,
    EnrollmentSampleInput,
    EnrollmentStatus,
    VoiceEnrollmentWorkflow,
)
from ai_engine.audio.speaker_verification.verifier import EcapaSpeakerVerifier
from ai_engine.contracts import (
    AntiSpoofResult,
    AudioQualityReport,
    LivenessChallengeResult,
    SpeakerVerificationResult,
)
from ai_engine.fusion.event_bus import AegisEventBus, EventPublishResult
from ai_engine.fusion.schemas import (
    EventStatus,
    EventType,
    PrivacyClassification,
    QualityStatus,
    SecurityEvent,
)
import torch


class VoiceImpersonationCategory(StrEnum):
    POTENTIAL_SPOOFING = "POTENTIAL_SPOOFING"
    SPEAKER_IDENTITY_MISMATCH = "SPEAKER_IDENTITY_MISMATCH"
    SUSPICIOUS_CONVERSATIONAL_LANGUAGE = "SUSPICIOUS_CONVERSATIONAL_LANGUAGE"
    LOW_QUALITY_AUDIO = "LOW_QUALITY_AUDIO"
    MISSING_ENROLLMENT = "MISSING_ENROLLMENT"
    MODEL_UNAVAILABLE = "MODEL_UNAVAILABLE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    DIFFERENT_GENUINE_SPEAKER = "DIFFERENT_GENUINE_SPEAKER"
    GENUINE_ENROLLED_VERIFIED = "GENUINE_ENROLLED_VERIFIED"
    UNCERTAIN = "UNCERTAIN"


@dataclass(frozen=True)
class VoiceSecurityAssessment:
    """Complete traceable result of independent audio analysis branches."""

    correlation_id: str
    assessment_category: VoiceImpersonationCategory
    voice_decision: VoiceDecision
    quality_report: AudioQualityReport
    speaker_result: SpeakerVerificationResult
    spoof_result: AntiSpoofResult
    liveness_result: LivenessChallengeResult | None
    replay_result: ReplayAnalysisResult | None
    scam_report: ScamLinguisticReport | None
    published_events: tuple[SecurityEvent, ...]
    publish_outcomes: tuple[EventPublishResult, ...]
    distinguished_findings: tuple[str, ...]
    explanation: str


class VoiceSecurityEngine:
    """Orchestrates ECAPA-TDNN, AASIST, Quality, ASR/Liveness, Arabic Scam Indicators, and EventBus."""

    def __init__(
        self,
        *,
        speaker_verifier: EcapaSpeakerVerifier,
        spoof_detector: BaseAntiSpoofDetector,
        event_bus: AegisEventBus | None = None,
        quality_analyzer: AudioQualityAnalyzer | None = None,
        decoder: AudioDecoderAdapter | None = None,
        preprocessor: CanonicalAudioPreprocessor | None = None,
        replay_analyzer: ExperimentalReplayAnalyzer | None = None,
        liveness_service: ChallengeLivenessService | None = None,
        scam_analyzer: ArabicScamIndicatorAnalyzer | None = None,
        decision_fusion: VoiceDecisionFusion | None = None,
    ) -> None:
        self._speaker = speaker_verifier
        self._spoof = spoof_detector
        self._bus = event_bus
        self._quality = quality_analyzer or AudioQualityAnalyzer()
        self._decoder = decoder or AudioDecoderAdapter()
        self._preprocessor = preprocessor or CanonicalAudioPreprocessor()
        self._replay = replay_analyzer or ExperimentalReplayAnalyzer()
        self._liveness = liveness_service or ChallengeLivenessService()
        self._scam = scam_analyzer or ArabicScamIndicatorAnalyzer()
        self._fusion = decision_fusion or VoiceDecisionFusion()

    def enroll_and_publish(
        self,
        *,
        workflow: VoiceEnrollmentWorkflow,
        template_id: str,
        consent_granted: bool,
        consent_granted_at_utc: datetime | None,
        samples: list[EnrollmentSampleInput],
        correlation_id: str | None = None,
    ) -> tuple[EnrollmentOutcome, EventPublishResult | None]:
        """Run consented enrollment and publish privacy-safe VOICE_ENROLLMENT event if bus is attached."""
        outcome = workflow.enroll(
            template_id=template_id,
            consent_granted=consent_granted,
            consent_granted_at_utc=consent_granted_at_utc,
            samples=samples,
        )
        if self._bus is None:
            return outcome, None
        now = datetime.now(timezone.utc)
        ev = SecurityEvent(
            event_id=f"enr-{uuid.uuid4().hex[:12]}",
            event_type=EventType.USER_STEP_UP,
            source_module="voice_enrollment",
            event_time_utc=now,
            ingest_time_utc=now,
            confidence=1.0 if outcome.status == EnrollmentStatus.ENROLLED else 0.9,
            risk_score=0.0 if outcome.status == EnrollmentStatus.ENROLLED else (
                None if outcome.status == EnrollmentStatus.MODEL_UNAVAILABLE else 0.45
            ),
            model_version=outcome.template.model_version if outcome.template else "unavailable",
            status=(
                EventStatus.PASSED
                if outcome.status == EnrollmentStatus.ENROLLED
                else (
                    EventStatus.MODEL_UNAVAILABLE
                    if outcome.status == EnrollmentStatus.MODEL_UNAVAILABLE
                    else EventStatus.FAILED
                )
            ),
            quality_status=QualityStatus.NOT_APPLICABLE,
            evidence_reference=f"enroll:{outcome.status.value}",
            privacy_classification=PrivacyClassification.INTERNAL_METADATA,
            correlation_id=correlation_id or f"enroll-{now.strftime('%Y%m%d%H%M%S')}",
            attributes={
                "sub_event": "VOICE_ENROLLMENT",
                "modality_family": "AUDIO",
                "accepted_samples": len(outcome.accepted_sample_ids),
                "rejected_samples": len(outcome.rejected_samples),
            },
        )
        return outcome, self._bus.publish(ev)

    def analyze_audio_bytes(
        self,
        audio_bytes: bytes,
        *,
        enrolled_template_id: str,
        audio_format: AudioFormat | None = None,
        pcm_sample_rate_hz: int | None = None,
        pcm_channels: int | None = None,
        challenge_id: str | None = None,
        transcript: str | None = None,
        expected_language: str = "ar-eg",
        financial_action: bool = False,
        correlation_id: str | None = None,
    ) -> VoiceSecurityAssessment:
        """Decode arbitrary supported audio bytes and run full independent assessment."""
        corr = correlation_id or f"voice-{uuid.uuid4().hex[:12]}"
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
            qual = AudioQualityReport(
                quality_status=QualityStatus.UNSUPPORTED_FORMAT,
                duration_seconds=0.0,
                sample_rate_hz=pcm_sample_rate_hz or 0,
                channel_count=pcm_channels or 0,
                snr_db=None,
                clipping_ratio=0.0,
                warnings=(exc.error_code.value,),
                silence_ratio=1.0,
                insufficient_quality_reasons=(exc.error_code.value,),
            )
            spk = SpeakerVerificationResult(
                status=EventStatus.INSUFFICIENT_AUDIO,
                similarity_score=None,
                threshold_applied=None,
                calibration_id="audio-contract-gate",
                quality_status=QualityStatus.UNSUPPORTED_FORMAT,
                model_version="unavailable",
                explanation=f"Audio decode failed: {exc.error_code.value}",
                speaker_state="INSUFFICIENT_AUDIO",
            )
            spoof = AntiSpoofResult(
                status=EventStatus.INSUFFICIENT_AUDIO,
                spoof_score=None,
                model_version="unavailable",
                supported_categories=(),
                quality_warnings=(exc.error_code.value,),
                explanation=f"Audio decode failed: {exc.error_code.value}",
            )
            return self._finalize(
                corr=corr,
                qual=qual,
                spk=spk,
                spoof=spoof,
                live=None,
                replay=None,
                scam=self._scam.analyze(transcript) if transcript else None,
                financial_action=financial_action,
            )

        arr = canon.waveform.squeeze(0).detach().cpu().numpy()
        return self._run_canonical_branches(
            canon=canon,
            mono_16k=arr,
            enrolled_template_id=enrolled_template_id,
            challenge_id=challenge_id,
            transcript=transcript,
            expected_language=expected_language,
            financial_action=financial_action,
            correlation_id=corr,
        )

    def analyze_mono_16k(
        self,
        waveform_mono_16khz: np.ndarray | list[float],
        *,
        enrolled_template_id: str,
        challenge_id: str | None = None,
        transcript: str | None = None,
        expected_language: str = "ar-eg",
        financial_action: bool = False,
        correlation_id: str | None = None,
    ) -> VoiceSecurityAssessment:
        """Analyze pre-normalized 16 kHz mono float32 samples with independent branches."""
        corr = correlation_id or f"voice-{uuid.uuid4().hex[:12]}"
        arr = np.asarray(waveform_mono_16khz, dtype=np.float32).reshape(-1)
        if arr.size == 0 or not bool(np.all(np.isfinite(arr))):
            qual = AudioQualityReport(
                quality_status=QualityStatus.SILENCE,
                duration_seconds=0.0,
                sample_rate_hz=16000,
                channel_count=1,
                snr_db=None,
                clipping_ratio=0.0,
                warnings=("EMPTY_OR_NON_FINITE",),
                silence_ratio=1.0,
                insufficient_quality_reasons=("EMPTY_OR_NON_FINITE",),
            )
            spk = self._speaker.verify(arr, enrolled_template_id)
            spoof = self._spoof.predict(arr)
            return self._finalize(
                corr=corr,
                qual=qual,
                spk=spk,
                spoof=spoof,
                live=None,
                replay=None,
                scam=self._scam.analyze(transcript) if transcript else None,
                financial_action=financial_action,
            )

        canon = CanonicalAudio(
            waveform=torch.from_numpy(np.ascontiguousarray(arr[np.newaxis, :], dtype=np.float32)),
            sample_rate_hz=16000,
            channels=1,
            num_frames=int(arr.size),
            duration_seconds=arr.size / 16000.0,
            original_metadata={"was_clipped_in_source": False},
            operations_applied=("direct_16k_mono_input",),
            resampling_clipping_detected=False,
        )
        return self._run_canonical_branches(
            canon=canon,
            mono_16k=arr,
            enrolled_template_id=enrolled_template_id,
            challenge_id=challenge_id,
            transcript=transcript,
            expected_language=expected_language,
            financial_action=financial_action,
            correlation_id=corr,
        )

    def _run_canonical_branches(
        self,
        *,
        canon: CanonicalAudio,
        mono_16k: np.ndarray,
        enrolled_template_id: str,
        challenge_id: str | None,
        transcript: str | None,
        expected_language: str,
        financial_action: bool,
        correlation_id: str,
    ) -> VoiceSecurityAssessment:
        qual = self._quality.analyze(canon)

        # Independent execution: an error in one model never disables the other branch.
        try:
            spk = self._speaker.verify(mono_16k, enrolled_template_id)
        except Exception as exc:
            spk = SpeakerVerificationResult(
                status=EventStatus.MODEL_UNAVAILABLE,
                similarity_score=None,
                threshold_applied=None,
                calibration_id="error-isolated",
                quality_status=qual.quality_status,
                model_version="unavailable",
                explanation=f"Speaker verification error isolated: {exc}",
                speaker_state="MODEL_UNAVAILABLE",
            )

        try:
            spoof = self._spoof.predict(mono_16k)
        except Exception as exc:
            spoof = AntiSpoofResult(
                status=EventStatus.MODEL_UNAVAILABLE,
                spoof_score=None,
                model_version="unavailable",
                supported_categories=(),
                quality_warnings=("SPOOF_BRANCH_ERROR_ISOLATED",),
                explanation=f"Spoof detection error isolated: {exc}",
            )

        replay = self._replay.analyze(mono_16k, sample_rate_hz=16000)

        live: LivenessChallengeResult | None = None
        asr_text = transcript
        if challenge_id:
            live = self._liveness.evaluate(
                challenge_id=challenge_id,
                waveform_mono_16khz=mono_16k,
            )
        elif asr_text is None and hasattr(self._liveness, "_asr"):
            asr_res = self._liveness._asr.transcribe(  # noqa: SLF001
                mono_16k, expected_language=expected_language
            )
            if asr_res.status == EventStatus.AVAILABLE and asr_res.text:
                asr_text = asr_res.text

        scam_report = self._scam.analyze(asr_text) if asr_text is not None else None

        return self._finalize(
            corr=correlation_id,
            qual=qual,
            spk=spk,
            spoof=spoof,
            live=live,
            replay=replay,
            scam=scam_report,
            financial_action=financial_action,
        )

    def _finalize(
        self,
        *,
        corr: str,
        qual: AudioQualityReport,
        spk: SpeakerVerificationResult,
        spoof: AntiSpoofResult,
        live: LivenessChallengeResult | None,
        replay: ReplayAnalysisResult | None,
        scam: ScamLinguisticReport | None,
        financial_action: bool,
    ) -> VoiceSecurityAssessment:
        from ai_engine.contracts import LivenessChallengeResult as _LivenessRes

        effective_live = live or _LivenessRes(
            challenge_id="optional-omitted",
            status=EventStatus.UNAVAILABLE,
            confidence=None,
            expires_at_utc=datetime.now(timezone.utc),
            limitations_note="Challenge-response liveness not requested for this check.",
            explanation="Optional liveness check omitted.",
        )

        decision = self._fusion.decide(
            speaker_result=spk,
            spoof_result=spoof,
            liveness_result=effective_live,
            quality_report=qual,
            financial_action=financial_action,
        )

        findings: list[str] = []
        if spoof.status == EventStatus.SPOOF_SUSPECTED:
            findings.append("POTENTIAL_SPOOFING")
        if spk.status == EventStatus.NON_MATCH:
            findings.append("SPEAKER_IDENTITY_MISMATCH")
        elif spk.speaker_state == "ENROLLMENT_REQUIRED":
            findings.append("MISSING_ENROLLMENT")
        if scam is not None and scam.severity in {
            ScamIndicatorSeverity.SUSPICIOUS,
            ScamIndicatorSeverity.HIGH_INDICATOR,
        }:
            findings.append("SUSPICIOUS_CONVERSATIONAL_LANGUAGE")
        if qual.quality_status != QualityStatus.OK:
            findings.append(f"LOW_QUALITY_AUDIO:{qual.quality_status.value}")
        if (
            spk.status == EventStatus.MODEL_UNAVAILABLE
            or spoof.status == EventStatus.MODEL_UNAVAILABLE
        ):
            findings.append("MODEL_UNAVAILABLE")

        # Documented calibrated assessment category distinguishing root cause
        if spoof.status == EventStatus.SPOOF_SUSPECTED:
            category = VoiceImpersonationCategory.POTENTIAL_SPOOFING
        elif scam is not None and scam.severity == ScamIndicatorSeverity.HIGH_INDICATOR and spk.status == EventStatus.NON_MATCH:
            category = VoiceImpersonationCategory.SPEAKER_IDENTITY_MISMATCH
        elif spk.status == EventStatus.NON_MATCH and spoof.status == EventStatus.GENUINE:
            category = VoiceImpersonationCategory.DIFFERENT_GENUINE_SPEAKER
        elif spk.status == EventStatus.NON_MATCH:
            category = VoiceImpersonationCategory.SPEAKER_IDENTITY_MISMATCH
        elif scam is not None and scam.severity in {
            ScamIndicatorSeverity.SUSPICIOUS,
            ScamIndicatorSeverity.HIGH_INDICATOR,
        }:
            category = VoiceImpersonationCategory.SUSPICIOUS_CONVERSATIONAL_LANGUAGE
        elif qual.quality_status != QualityStatus.OK:
            category = VoiceImpersonationCategory.LOW_QUALITY_AUDIO
        elif spk.speaker_state == "ENROLLMENT_REQUIRED":
            category = VoiceImpersonationCategory.MISSING_ENROLLMENT
        elif (
            spk.status == EventStatus.MODEL_UNAVAILABLE
            or spoof.status == EventStatus.MODEL_UNAVAILABLE
        ):
            category = VoiceImpersonationCategory.MODEL_UNAVAILABLE
        elif (
            spk.status == EventStatus.MATCH
            and spoof.status == EventStatus.GENUINE
            and (
                decision.combined_decision == VoiceCombinedDecision.VERIFIED
                or effective_live.challenge_id == "optional-omitted"
            )
        ):
            category = VoiceImpersonationCategory.GENUINE_ENROLLED_VERIFIED
        elif spk.status == EventStatus.UNCERTAIN or spoof.status == EventStatus.UNCERTAIN:
            category = VoiceImpersonationCategory.UNCERTAIN
        else:
            category = VoiceImpersonationCategory.INSUFFICIENT_EVIDENCE

        events: list[SecurityEvent] = [
            self._quality.to_security_event(qual, correlation_id=corr),
            self._speaker.to_security_event(spk, correlation_id=corr),
            self._spoof.to_security_event(spoof, correlation_id=corr),
        ]
        if live is not None:
            events.append(self._liveness.to_security_event(live, correlation_id=corr))
        if scam is not None:
            events.append(self._scam.to_security_event(scam, correlation_id=corr))

        publish_results: list[EventPublishResult] = []
        if self._bus is not None:
            for ev in events:
                publish_results.append(self._bus.publish(ev))

        return VoiceSecurityAssessment(
            correlation_id=corr,
            assessment_category=category,
            voice_decision=decision,
            quality_report=qual,
            speaker_result=spk,
            spoof_result=spoof,
            liveness_result=live,
            replay_result=replay,
            scam_report=scam,
            published_events=tuple(events),
            publish_outcomes=tuple(publish_results),
            distinguished_findings=tuple(findings),
            explanation=(
                f"Assessment={category.value}; "
                f"speaker={spk.speaker_state or spk.status.value}, "
                f"spoof={spoof.status.value}, "
                f"quality={qual.quality_status.value}"
                + (f", scam={scam.severity.value}" if scam is not None else "")
            ),
        )
