"""Conservative voice decision fusion keeping all signals independently visible (AX-505)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from ai_engine.contracts import (
    AntiSpoofResult,
    AudioQualityReport,
    LivenessChallengeResult,
    SpeakerVerificationResult,
)
from ai_engine.fusion.schemas import EventStatus, QualityStatus


class VoiceCombinedDecision(StrEnum):
    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"
    UNCERTAIN = "UNCERTAIN"
    RETRY_REQUIRED = "RETRY_REQUIRED"


@dataclass(frozen=True)
class VoiceDecision:
    """Separates identity, anti-spoof, liveness, and quality before conservative decision."""

    combined_decision: VoiceCombinedDecision
    step_up_required: bool
    recommended_next_step: str
    speaker_result: SpeakerVerificationResult
    spoof_result: AntiSpoofResult
    liveness_result: LivenessChallengeResult
    quality_report: AudioQualityReport
    model_availability: dict[str, str]
    financial_action: bool
    evidence_notes: tuple[str, ...]


class VoiceDecisionFusion:
    """Combines speaker, anti-spoof, liveness, and quality without letting identity mask spoofing."""

    def decide(
        self,
        *,
        speaker_result: SpeakerVerificationResult,
        spoof_result: AntiSpoofResult,
        liveness_result: LivenessChallengeResult,
        quality_report: AudioQualityReport,
        financial_action: bool = False,
    ) -> VoiceDecision:
        """Compute conservative decision across independently visible voice signals."""
        availability = {
            "ecapa_tdnn": (
                "UNAVAILABLE"
                if speaker_result.status == EventStatus.MODEL_UNAVAILABLE
                else "AVAILABLE"
            ),
            "aasist": (
                "UNAVAILABLE"
                if spoof_result.status == EventStatus.MODEL_UNAVAILABLE
                else "AVAILABLE"
            ),
            "challenge_asr": (
                "UNAVAILABLE"
                if liveness_result.status
                in {EventStatus.UNAVAILABLE, EventStatus.MODEL_UNAVAILABLE}
                else "AVAILABLE"
            ),
        }

        notes: list[str] = []

        # 1. Strongest safety invariant: anti-spoof warning can NEVER be overridden by identity match.
        if spoof_result.status == EventStatus.SPOOF_SUSPECTED:
            notes.append(
                "Anti-spoofing flagged SPOOF_SUSPECTED; speaker similarity cannot override spoof risk."
            )
            return VoiceDecision(
                combined_decision=VoiceCombinedDecision.REJECTED,
                step_up_required=True,
                recommended_next_step="Reject voice factor and require independent OS/bank step-up.",
                speaker_result=speaker_result,
                spoof_result=spoof_result,
                liveness_result=liveness_result,
                quality_report=quality_report,
                model_availability=availability,
                financial_action=financial_action,
                evidence_notes=tuple(notes),
            )

        # 2. Speaker mismatch -> REJECTED
        if speaker_result.status == EventStatus.NON_MATCH:
            notes.append("Speaker identity verification returned NON_MATCH.")
            return VoiceDecision(
                combined_decision=VoiceCombinedDecision.REJECTED,
                step_up_required=True,
                recommended_next_step="Reject voice verification and require independent authentication.",
                speaker_result=speaker_result,
                spoof_result=spoof_result,
                liveness_result=liveness_result,
                quality_report=quality_report,
                model_availability=availability,
                financial_action=financial_action,
                evidence_notes=tuple(notes),
            )

        # 3. Audio quality / insufficient audio -> RETRY_REQUIRED
        if (
            quality_report.quality_status != QualityStatus.OK
            or speaker_result.status == EventStatus.INSUFFICIENT_AUDIO
            or spoof_result.status == EventStatus.INSUFFICIENT_AUDIO
        ):
            notes.append(
                f"Audio quality gate triggered retry ({quality_report.quality_status.value})."
            )
            return VoiceDecision(
                combined_decision=VoiceCombinedDecision.RETRY_REQUIRED,
                step_up_required=True,
                recommended_next_step="Record again in a quieter environment with clear speech.",
                speaker_result=speaker_result,
                spoof_result=spoof_result,
                liveness_result=liveness_result,
                quality_report=quality_report,
                model_availability=availability,
                financial_action=financial_action,
                evidence_notes=tuple(notes),
            )

        # 4. Challenge expired or failed -> RETRY_REQUIRED
        if liveness_result.status in {EventStatus.FAILED, EventStatus.EXPIRED}:
            notes.append(f"Challenge liveness returned {liveness_result.status.value}.")
            return VoiceDecision(
                combined_decision=VoiceCombinedDecision.RETRY_REQUIRED,
                step_up_required=True,
                recommended_next_step="Issue a fresh challenge phrase and retry verification.",
                speaker_result=speaker_result,
                spoof_result=spoof_result,
                liveness_result=liveness_result,
                quality_report=quality_report,
                model_availability=availability,
                financial_action=financial_action,
                evidence_notes=tuple(notes),
            )

        # 5. Missing models or uncertain sub-signals -> UNCERTAIN (never false VERIFIED)
        if (
            speaker_result.status in {EventStatus.MODEL_UNAVAILABLE, EventStatus.UNCERTAIN}
            or spoof_result.status in {EventStatus.MODEL_UNAVAILABLE, EventStatus.UNCERTAIN}
            or liveness_result.status
            in {EventStatus.UNAVAILABLE, EventStatus.MODEL_UNAVAILABLE, EventStatus.UNCERTAIN}
        ):
            notes.append(
                "One or more voice verification checks are unavailable or uncertain; "
                "cannot return VERIFIED."
            )
            return VoiceDecision(
                combined_decision=VoiceCombinedDecision.UNCERTAIN,
                step_up_required=True,
                recommended_next_step="Complete independent OS biometric or bank step-up verification.",
                speaker_result=speaker_result,
                spoof_result=spoof_result,
                liveness_result=liveness_result,
                quality_report=quality_report,
                model_availability=availability,
                financial_action=financial_action,
                evidence_notes=tuple(notes),
            )

        # 6. All signals affirmatively cleared (MATCH + GENUINE + PASSED + OK)
        notes.append("Speaker MATCH, anti-spoof GENUINE, challenge PASSED, and audio quality OK.")
        if financial_action:
            notes.append(
                "Financial action policy enforced: voice biometrics alone cannot approve "
                "sensitive financial transactions; independent step-up required."
            )
            next_step = "Voice checks passed; complete OS biometric or bank confirmation to proceed."
        else:
            next_step = "Voice verification passed; no additional action required for low-risk flow."

        return VoiceDecision(
            combined_decision=VoiceCombinedDecision.VERIFIED,
            step_up_required=financial_action,
            recommended_next_step=next_step,
            speaker_result=speaker_result,
            spoof_result=spoof_result,
            liveness_result=liveness_result,
            quality_report=quality_report,
            model_availability=availability,
            financial_action=financial_action,
            evidence_notes=tuple(notes),
        )
