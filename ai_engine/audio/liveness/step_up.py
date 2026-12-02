"""Independent step-up authentication policy and OS biometric interface (AX-506)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, runtime_checkable

from ai_engine.audio.liveness.voice_decision import VoiceCombinedDecision, VoiceDecision


class StepUpStatus(StrEnum):
    APPROVED = "APPROVED"
    CANCELLED = "CANCELLED"
    LOCKED_OUT = "LOCKED_OUT"
    HARDWARE_UNAVAILABLE = "HARDWARE_UNAVAILABLE"
    FAILED = "FAILED"


@dataclass(frozen=True)
class StepUpResult:
    """Result from an independent OS biometric or out-of-band confirmation factor."""

    status: StepUpStatus
    factor_type: str  # e.g., "android_biometric_prompt", "ios_local_auth", "bank_oob"
    reason: str


@dataclass(frozen=True)
class ActionAuthorizationDecision:
    """Final gate determining whether a sensitive action may proceed."""

    authorized: bool
    requires_step_up: bool
    voice_decision: VoiceCombinedDecision
    step_up_result: StepUpResult | None
    reason: str


@runtime_checkable
class StepUpAuthenticator(Protocol):
    """Interface implemented by Android BiometricPrompt / iOS LocalAuthentication in AX-809."""

    def authenticate(self, *, localized_reason: str) -> StepUpResult:
        """Prompt user for an independent platform biometric or device credential."""


def evaluate_sensitive_action_gate(
    *,
    voice_decision: VoiceDecision,
    is_sensitive_financial_action: bool,
    step_up_result: StepUpResult | None = None,
) -> ActionAuthorizationDecision:
    """Enforce that high-risk/financial actions can NEVER be approved by voice alone."""
    must_step_up = is_sensitive_financial_action or voice_decision.step_up_required

    if voice_decision.combined_decision == VoiceCombinedDecision.REJECTED:
        return ActionAuthorizationDecision(
            authorized=False,
            requires_step_up=True,
            voice_decision=voice_decision.combined_decision,
            step_up_result=step_up_result,
            reason="Voice verification was REJECTED; action blocked pending independent review.",
        )

    if must_step_up:
        if step_up_result is None:
            return ActionAuthorizationDecision(
                authorized=False,
                requires_step_up=True,
                voice_decision=voice_decision.combined_decision,
                step_up_result=None,
                reason=(
                    "Independent OS biometric or bank step-up factor is required; "
                    "voice alone cannot authorize this action."
                ),
            )
        if step_up_result.status != StepUpStatus.APPROVED:
            return ActionAuthorizationDecision(
                authorized=False,
                requires_step_up=True,
                voice_decision=voice_decision.combined_decision,
                step_up_result=step_up_result,
                reason=f"Step-up factor did not approve ({step_up_result.status.value}): {step_up_result.reason}",
            )
        return ActionAuthorizationDecision(
            authorized=True,
            requires_step_up=True,
            voice_decision=voice_decision.combined_decision,
            step_up_result=step_up_result,
            reason=f"Authorized via independent step-up factor ({step_up_result.factor_type}).",
        )

    return ActionAuthorizationDecision(
        authorized=(voice_decision.combined_decision == VoiceCombinedDecision.VERIFIED),
        requires_step_up=False,
        voice_decision=voice_decision.combined_decision,
        step_up_result=step_up_result,
        reason="Low-risk non-financial flow authorized by verified voice checks.",
    )
