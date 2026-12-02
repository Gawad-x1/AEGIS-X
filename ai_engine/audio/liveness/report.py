"""Privacy-safe user-facing voice verification explanation report (AX-507)."""

from __future__ import annotations

from dataclasses import dataclass

from ai_engine.audio.liveness.step_up import ActionAuthorizationDecision
from ai_engine.audio.liveness.voice_decision import VoiceCombinedDecision, VoiceDecision
from ai_engine.fusion.schemas import EventStatus


@dataclass(frozen=True)
class VoiceSignalSummary:
    """Individual signal summary exposed without raw biometric vectors or audio."""

    signal_name: str
    status: str
    score: float | None
    model_version: str
    detail: str


@dataclass(frozen=True)
class VoiceExplanationReport:
    """User-facing explanation report preserving signal separation and limitations."""

    combined_decision: VoiceCombinedDecision
    step_up_required: bool
    signals: tuple[VoiceSignalSummary, ...]
    uncertainties_and_limits: tuple[str, ...]
    recommended_next_step: str
    summary_text: str


def build_voice_explanation_report(
    decision: VoiceDecision,
    *,
    authorization: ActionAuthorizationDecision | None = None,
) -> VoiceExplanationReport:
    """Render an evidence-backed, privacy-safe report from VoiceDecision."""
    signals = (
        VoiceSignalSummary(
            signal_name="speaker_identity",
            status=decision.speaker_result.status.value,
            score=decision.speaker_result.similarity_score,
            model_version=decision.speaker_result.model_version,
            detail=decision.speaker_result.explanation,
        ),
        VoiceSignalSummary(
            signal_name="audio_anti_spoofing",
            status=decision.spoof_result.status.value,
            score=decision.spoof_result.spoof_score,
            model_version=decision.spoof_result.model_version,
            detail=decision.spoof_result.explanation,
        ),
        VoiceSignalSummary(
            signal_name="challenge_liveness",
            status=decision.liveness_result.status.value,
            score=decision.liveness_result.confidence,
            model_version="challenge-response-v1",
            detail=decision.liveness_result.explanation,
        ),
        VoiceSignalSummary(
            signal_name="audio_quality",
            status=decision.quality_report.quality_status.value,
            score=decision.quality_report.snr_db,
            model_version="signal-quality-v1",
            detail=", ".join(decision.quality_report.warnings) or "Signal quality checks passed.",
        ),
    )

    uncertainties: list[str] = [decision.liveness_result.limitations_note]
    for model_name, avail in sorted(decision.model_availability.items()):
        if avail != "AVAILABLE":
            uncertainties.append(f"MODEL_UNAVAILABLE:{model_name}")
    if decision.speaker_result.status == EventStatus.UNCERTAIN:
        uncertainties.append("SPEAKER_SIMILARITY_IN_UNCERTAIN_BAND")
    if decision.spoof_result.status == EventStatus.UNCERTAIN:
        uncertainties.append("ANTI_SPOOF_SCORE_IN_UNCERTAIN_BAND")
    if authorization is not None and not authorization.authorized:
        uncertainties.append(f"AUTHORIZATION_HELD:{authorization.reason}")

    summary_text = (
        f"Voice decision: {decision.combined_decision.value}. "
        f"Identity={decision.speaker_result.status.value}, "
        f"AntiSpoof={decision.spoof_result.status.value}, "
        f"Challenge={decision.liveness_result.status.value}, "
        f"Quality={decision.quality_report.quality_status.value}. "
        f"{' '.join(decision.evidence_notes)}"
    )

    return VoiceExplanationReport(
        combined_decision=decision.combined_decision,
        step_up_required=decision.step_up_required,
        signals=signals,
        uncertainties_and_limits=tuple(uncertainties),
        recommended_next_step=decision.recommended_next_step,
        summary_text=summary_text,
    )
