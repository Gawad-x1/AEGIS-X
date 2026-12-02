"""Canonical event & fusion schemas re-exported for backend APIs (AX-004 / AX-005).

Single source of truth: imports directly from `ai_engine.fusion.schemas` so
Python AI engine and FastAPI backend cannot drift.
"""

from ai_engine.fusion.schemas import (
    SCHEMA_VERSION,
    AlertState,
    DuplicateStatus,
    EventStatus,
    EventType,
    FusionDecision,
    PrivacyClassification,
    QualityStatus,
    RecommendedAction,
    RiskLevel,
    SecurityEvent,
    SignalContribution,
)

__all__ = [
    "SCHEMA_VERSION",
    "AlertState",
    "DuplicateStatus",
    "EventStatus",
    "EventType",
    "FusionDecision",
    "PrivacyClassification",
    "QualityStatus",
    "RecommendedAction",
    "RiskLevel",
    "SecurityEvent",
    "SignalContribution",
]
