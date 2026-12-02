"""AEGIS-X Challenge-Response Liveness and Voice Decision Fusion (Phase 5: AX-501..AX-507)."""

from ai_engine.audio.liveness.asr import (
    AsrEngine,
    AsrTranscription,
    CallableAsrAdapter,
    UnavailableAsrEngine,
    WhisperTransformersAsrEngine,
)
from ai_engine.audio.liveness.challenge import (
    ChallengeGenerator,
    ChallengePolicy,
    ChallengeRecord,
    ChallengeStatus,
)
from ai_engine.audio.liveness.matcher import (
    ChallengeMatchConfig,
    ChallengeMatcher,
    ChallengeMatchResult,
    normalize_challenge_text,
)
from ai_engine.audio.liveness.report import (
    VoiceExplanationReport,
    VoiceSignalSummary,
    build_voice_explanation_report,
)
from ai_engine.audio.liveness.service import (
    LIVENESS_LIMITATIONS_NOTE,
    ChallengeLivenessService,
)
from ai_engine.audio.liveness.step_up import (
    ActionAuthorizationDecision,
    StepUpAuthenticator,
    StepUpResult,
    StepUpStatus,
    evaluate_sensitive_action_gate,
)
from ai_engine.audio.liveness.voice_decision import (
    VoiceCombinedDecision,
    VoiceDecision,
    VoiceDecisionFusion,
)

__all__ = [
    "ActionAuthorizationDecision",
    "AsrEngine",
    "AsrTranscription",
    "CallableAsrAdapter",
    "ChallengeGenerator",
    "ChallengeLivenessService",
    "ChallengeMatchConfig",
    "ChallengeMatchResult",
    "ChallengeMatcher",
    "ChallengePolicy",
    "ChallengeRecord",
    "ChallengeStatus",
    "LIVENESS_LIMITATIONS_NOTE",
    "StepUpAuthenticator",
    "StepUpResult",
    "StepUpStatus",
    "UnavailableAsrEngine",
    "VoiceCombinedDecision",
    "VoiceDecision",
    "VoiceDecisionFusion",
    "VoiceExplanationReport",
    "VoiceSignalSummary",
    "WhisperTransformersAsrEngine",
    "build_voice_explanation_report",
    "evaluate_sensitive_action_gate",
    "normalize_challenge_text",
]
