"""Unit tests for conservative voice decision fusion, step-up gate, and report (AX-505..AX-507)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from ai_engine.audio.liveness import (
    LIVENESS_LIMITATIONS_NOTE,
    StepUpResult,
    StepUpStatus,
    VoiceCombinedDecision,
    VoiceDecisionFusion,
    build_voice_explanation_report,
    evaluate_sensitive_action_gate,
)
from ai_engine.contracts import (
    AntiSpoofResult,
    AudioQualityReport,
    LivenessChallengeResult,
    SpeakerVerificationResult,
)
from ai_engine.fusion.schemas import EventStatus, QualityStatus


def _spk(status: EventStatus, score: float | None = 0.85) -> SpeakerVerificationResult:
    return SpeakerVerificationResult(
        status=status,
        similarity_score=score,
        threshold_applied=0.50 if score is not None else None,
        calibration_id="cal-v1",
        quality_status=QualityStatus.OK if status != EventStatus.INSUFFICIENT_AUDIO else QualityStatus.SILENCE,
        model_version="unavailable" if status == EventStatus.MODEL_UNAVAILABLE else "ecapa-v1",
        explanation=f"Speaker status={status.value}.",
    )


def _spoof(status: EventStatus, score: float | None = 0.05) -> AntiSpoofResult:
    return AntiSpoofResult(
        status=status,
        spoof_score=score,
        model_version="unavailable" if status == EventStatus.MODEL_UNAVAILABLE else "aasist-v1",
        supported_categories=("synthetic_tts", "voice_conversion"),
        quality_warnings=(),
        explanation=f"Spoof status={status.value}.",
    )


def _live(status: EventStatus, conf: float | None = 0.92) -> LivenessChallengeResult:
    now = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
    return LivenessChallengeResult(
        challenge_id="chg-1",
        status=status,
        confidence=conf,
        expires_at_utc=now + timedelta(seconds=60),
        limitations_note=LIVENESS_LIMITATIONS_NOTE,
        explanation=f"Liveness status={status.value}.",
    )


def _qual(status: QualityStatus = QualityStatus.OK) -> AudioQualityReport:
    return AudioQualityReport(
        quality_status=status,
        duration_seconds=1.5,
        sample_rate_hz=16000,
        channel_count=1,
        snr_db=25.0,
        clipping_ratio=0.0,
        warnings=() if status == QualityStatus.OK else (status.value,),
    )


@pytest.mark.unit
@pytest.mark.security
def test_voice_decision_fusion_all_invariants_and_states() -> None:
    fusion = VoiceDecisionFusion()

    # 1. Spoof suspected CANNOT be overridden by high speaker match + passed liveness
    spoof_override = fusion.decide(
        speaker_result=_spk(EventStatus.MATCH, 0.98),
        spoof_result=_spoof(EventStatus.SPOOF_SUSPECTED, 0.94),
        liveness_result=_live(EventStatus.PASSED, 0.95),
        quality_report=_qual(QualityStatus.OK),
    )
    assert spoof_override.combined_decision == VoiceCombinedDecision.REJECTED
    assert spoof_override.step_up_required is True

    # 2. Speaker mismatch -> REJECTED
    non_match = fusion.decide(
        speaker_result=_spk(EventStatus.NON_MATCH, 0.12),
        spoof_result=_spoof(EventStatus.GENUINE, 0.04),
        liveness_result=_live(EventStatus.PASSED, 0.90),
        quality_report=_qual(QualityStatus.OK),
    )
    assert non_match.combined_decision == VoiceCombinedDecision.REJECTED

    # 3. Bad quality -> RETRY_REQUIRED
    retry_q = fusion.decide(
        speaker_result=_spk(EventStatus.INSUFFICIENT_AUDIO, None),
        spoof_result=_spoof(EventStatus.INSUFFICIENT_AUDIO, None),
        liveness_result=_live(EventStatus.UNCERTAIN, None),
        quality_report=_qual(QualityStatus.SILENCE),
    )
    assert retry_q.combined_decision == VoiceCombinedDecision.RETRY_REQUIRED

    # 4. Expired challenge -> RETRY_REQUIRED
    retry_exp = fusion.decide(
        speaker_result=_spk(EventStatus.MATCH, 0.85),
        spoof_result=_spoof(EventStatus.GENUINE, 0.05),
        liveness_result=_live(EventStatus.EXPIRED, None),
        quality_report=_qual(QualityStatus.OK),
    )
    assert retry_exp.combined_decision == VoiceCombinedDecision.RETRY_REQUIRED

    # 5. Unavailable model -> UNCERTAIN (never VERIFIED)
    unavail = fusion.decide(
        speaker_result=_spk(EventStatus.MATCH, 0.85),
        spoof_result=_spoof(EventStatus.MODEL_UNAVAILABLE, None),
        liveness_result=_live(EventStatus.PASSED, 0.90),
        quality_report=_qual(QualityStatus.OK),
    )
    assert unavail.combined_decision == VoiceCombinedDecision.UNCERTAIN
    assert unavail.model_availability["aasist"] == "UNAVAILABLE"

    # 6. All verified (low-risk non-financial) -> VERIFIED, step_up_required=False
    verified_low = fusion.decide(
        speaker_result=_spk(EventStatus.MATCH, 0.88),
        spoof_result=_spoof(EventStatus.GENUINE, 0.03),
        liveness_result=_live(EventStatus.PASSED, 0.95),
        quality_report=_qual(QualityStatus.OK),
        financial_action=False,
    )
    assert verified_low.combined_decision == VoiceCombinedDecision.VERIFIED
    assert verified_low.step_up_required is False


@pytest.mark.unit
@pytest.mark.security
def test_financial_action_requires_independent_step_up_and_builds_safe_report() -> None:
    fusion = VoiceDecisionFusion()
    verified_fin = fusion.decide(
        speaker_result=_spk(EventStatus.MATCH, 0.91),
        spoof_result=_spoof(EventStatus.GENUINE, 0.02),
        liveness_result=_live(EventStatus.PASSED, 0.96),
        quality_report=_qual(QualityStatus.OK),
        financial_action=True,
    )
    assert verified_fin.combined_decision == VoiceCombinedDecision.VERIFIED
    assert verified_fin.step_up_required is True

    # Voice alone CANNOT authorize financial action
    gate_no_stepup = evaluate_sensitive_action_gate(
        voice_decision=verified_fin,
        is_sensitive_financial_action=True,
        step_up_result=None,
    )
    assert gate_no_stepup.authorized is False

    # Cancelled OS biometric -> blocked
    gate_cancelled = evaluate_sensitive_action_gate(
        voice_decision=verified_fin,
        is_sensitive_financial_action=True,
        step_up_result=StepUpResult(
            status=StepUpStatus.CANCELLED,
            factor_type="android_biometric_prompt",
            reason="User cancelled prompt",
        ),
    )
    assert gate_cancelled.authorized is False

    # Approved OS biometric -> authorized
    gate_approved = evaluate_sensitive_action_gate(
        voice_decision=verified_fin,
        is_sensitive_financial_action=True,
        step_up_result=StepUpResult(
            status=StepUpStatus.APPROVED,
            factor_type="android_biometric_prompt",
            reason="BiometricPrompt succeeded",
        ),
    )
    assert gate_approved.authorized is True

    report = build_voice_explanation_report(verified_fin, authorization=gate_no_stepup)
    assert len(report.signals) == 4
    assert LIVENESS_LIMITATIONS_NOTE in report.uncertainties_and_limits
    assert "embedding" not in report.summary_text.lower()
