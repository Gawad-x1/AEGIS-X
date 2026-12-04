"""Versioned event and fusion decision schemas for AEGIS-X (AX-004).

Matches `contracts/schemas/security_event.schema.json` and
`contracts/schemas/fusion_decision.schema.json` field-for-field.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA_VERSION = "1.0.0"

PROHIBITED_ATTRIBUTE_KEYS: frozenset[str] = frozenset(
    {
        "raw_audio",
        "audio_bytes",
        "pcm",
        "pcm_bytes",
        "wav",
        "waveform",
        "embedding",
        "embeddings",
        "voice_embedding",
        "voice_template",
        "biometric_vector",
        "otp",
        "otp_code",
        "sms",
        "sms_body",
        "sms_code",
        "password",
        "passcode",
        "pin",
        "secret",
        "api_key",
        "private_key",
        "access_token",
        "refresh_token",
    }
)

_SENSITIVE_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"data:audio/", re.IGNORECASE),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b(otp|passcode|pin)\s*[:=]\s*\d{4,8}\b", re.IGNORECASE),
    re.compile(r"\b(api_key|secret|password|access_token|refresh_token)\s*[:=]\s*\S+", re.IGNORECASE),
    re.compile(r"\bBearer\s+[A-Za-z0-9._-]{20,}", re.IGNORECASE),
)

AttributeScalar = str | int | float | bool | None
AttributeValue = AttributeScalar | list[AttributeScalar]


class EventType(StrEnum):
    SPEAKER_VERIFICATION = "SPEAKER_VERIFICATION"
    AUDIO_ANTI_SPOOF = "AUDIO_ANTI_SPOOF"
    CHALLENGE_LIVENESS = "CHALLENGE_LIVENESS"
    AUDIO_QUALITY = "AUDIO_QUALITY"
    URL_INSPECTION = "URL_INSPECTION"
    PLATFORM_SECURITY = "PLATFORM_SECURITY"
    USER_STEP_UP = "USER_STEP_UP"
    SYSTEM_DIAGNOSTIC = "SYSTEM_DIAGNOSTIC"


class EventStatus(StrEnum):
    MATCH = "MATCH"
    NON_MATCH = "NON_MATCH"
    UNCERTAIN = "UNCERTAIN"
    INSUFFICIENT_AUDIO = "INSUFFICIENT_AUDIO"
    MODEL_UNAVAILABLE = "MODEL_UNAVAILABLE"
    GENUINE = "GENUINE"
    SPOOF_SUSPECTED = "SPOOF_SUSPECTED"
    PASSED = "PASSED"
    FAILED = "FAILED"
    EXPIRED = "EXPIRED"
    SAFE = "SAFE"
    BENIGN = "BENIGN"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"
    BLOCKED = "BLOCKED"
    UNKNOWN = "UNKNOWN"
    AVAILABLE = "AVAILABLE"
    LIMITED = "LIMITED"
    UNAVAILABLE = "UNAVAILABLE"


class QualityStatus(StrEnum):
    OK = "OK"
    LOW_SNR = "LOW_SNR"
    CLIPPING = "CLIPPING"
    TOO_SHORT = "TOO_SHORT"
    SILENCE = "SILENCE"
    UNSUPPORTED_FORMAT = "UNSUPPORTED_FORMAT"
    DEGRADED = "DEGRADED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNKNOWN = "UNKNOWN"


class PrivacyClassification(StrEnum):
    PUBLIC = "PUBLIC"
    INTERNAL_METADATA = "INTERNAL_METADATA"
    PSEUDONYMIZED_RISK = "PSEUDONYMIZED_RISK"
    SENSITIVE_REDACTED = "SENSITIVE_REDACTED"


class RiskLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


class RecommendedAction(StrEnum):
    NONE = "NONE"
    WARN_USER = "WARN_USER"
    REQUIRE_CHALLENGE = "REQUIRE_CHALLENGE"
    REQUIRE_STEP_UP_AUTH = "REQUIRE_STEP_UP_AUTH"
    BLOCK_LINK_UNTIL_CONFIRMED = "BLOCK_LINK_UNTIL_CONFIRMED"
    COLLECT_MORE_EVIDENCE = "COLLECT_MORE_EVIDENCE"


class DuplicateStatus(StrEnum):
    UNIQUE = "UNIQUE"
    DUPLICATE_EVENT_ID = "DUPLICATE_EVENT_ID"
    DUPLICATE_EVIDENCE = "DUPLICATE_EVIDENCE"


class AlertState(StrEnum):
    NEW = "NEW"
    ACTIVE = "ACTIVE"
    COOLDOWN_SUPPRESSED = "COOLDOWN_SUPPRESSED"
    ESCALATED = "ESCALATED"
    DISMISSED = "DISMISSED"
    EXPIRED = "EXPIRED"


UNSCORED_STATUSES: frozenset[EventStatus] = frozenset(
    {
        EventStatus.MODEL_UNAVAILABLE,
        EventStatus.INSUFFICIENT_AUDIO,
        EventStatus.UNAVAILABLE,
    }
)


def _check_privacy_safe_string(value: str, field_name: str) -> None:
    for pattern in _SENSITIVE_VALUE_PATTERNS:
        if pattern.search(value):
            raise ValueError(
                f"Privacy violation in '{field_name}': sensitive audio/secret pattern detected."
            )


class SecurityEvent(BaseModel):
    """Canonical cross-modal security event (v1.0.0)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(min_length=1, max_length=128)
    schema_version: str = Field(default=SCHEMA_VERSION)
    event_type: EventType
    source_module: str = Field(min_length=1, max_length=64)
    event_time_utc: datetime
    ingest_time_utc: datetime
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    risk_score: float | None = Field(default=None, ge=0.0, le=1.0)
    model_version: str = Field(min_length=1, max_length=128)
    status: EventStatus
    quality_status: QualityStatus
    evidence_reference: str = Field(min_length=1, max_length=256)
    privacy_classification: PrivacyClassification
    correlation_id: str | None = Field(default=None, min_length=1, max_length=128)
    attributes: dict[str, AttributeValue] = Field(default_factory=dict)

    @field_validator("schema_version")
    @classmethod
    def _validate_schema_version(cls, value: str) -> str:
        if value != SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported schema_version '{value}'; expected '{SCHEMA_VERSION}'."
            )
        return value

    @field_validator("event_id", "source_module", "model_version", "evidence_reference")
    @classmethod
    def _validate_non_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Identifier/metadata field cannot be blank.")
        return stripped

    @field_validator("evidence_reference")
    @classmethod
    def _validate_evidence_privacy(cls, value: str) -> str:
        _check_privacy_safe_string(value, "evidence_reference")
        return value

    @field_validator("event_time_utc", "ingest_time_utc")
    @classmethod
    def _require_timezone_and_convert_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Timestamp must be timezone-aware UTC (or ISO-8601 with offset).")
        return value.astimezone(timezone.utc)

    @field_validator("attributes")
    @classmethod
    def _validate_attributes_privacy(
        cls, value: dict[str, AttributeValue]
    ) -> dict[str, AttributeValue]:
        for raw_key, attr_val in value.items():
            normalized_key = raw_key.strip().lower()
            if normalized_key in PROHIBITED_ATTRIBUTE_KEYS:
                raise ValueError(
                    f"Privacy violation: attribute key '{raw_key}' is prohibited in event logs."
                )
            if isinstance(attr_val, str):
                _check_privacy_safe_string(attr_val, f"attributes.{raw_key}")
            elif isinstance(attr_val, list):
                for item in attr_val:
                    if isinstance(item, str):
                        _check_privacy_safe_string(item, f"attributes.{raw_key}[]")
        return value

    @model_validator(mode="after")
    def _validate_unavailable_model_invariant(self) -> SecurityEvent:
        if self.status in UNSCORED_STATUSES and (
            self.confidence is not None or self.risk_score is not None
        ):
            raise ValueError(
                f"Status '{self.status.value}' must not fabricate confidence or risk_score."
            )
        return self

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serialize with ISO-8601 'Z' UTC timestamps matching JSON Schema fixtures."""
        data = self.model_dump(mode="json")
        data["event_time_utc"] = self.event_time_utc.isoformat().replace("+00:00", "Z")
        data["ingest_time_utc"] = self.ingest_time_utc.isoformat().replace("+00:00", "Z")
        return data


class SignalContribution(BaseModel):
    """Individual module signal contribution inside a FusionDecision."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str
    event_type: EventType
    source_module: str
    status: EventStatus
    risk_score: float | None = Field(default=None, ge=0.0, le=1.0)
    weight_applied: float = Field(ge=0.0)
    evidence_reference: str


class FusionDecision(BaseModel):
    """Order-agnostic baseline risk fusion decision (AX-106 / AX-108)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    decision_id: str = Field(min_length=1, max_length=128)
    schema_version: str = Field(default=SCHEMA_VERSION)
    correlation_id: str | None = Field(default=None, max_length=128)
    evaluated_at_utc: datetime
    window_start_utc: datetime
    window_end_utc: datetime
    risk_level: RiskLevel
    aggregated_risk_score: float | None = Field(default=None, ge=0.0, le=1.0)
    calibration_version: str = Field(min_length=1)
    threshold_source: str = Field(min_length=1)
    model_disclaimer: str = Field(min_length=1)
    recommended_action: RecommendedAction
    contributions: list[SignalContribution] = Field(default_factory=list)
    uncertainties: list[str] = Field(default_factory=list)
    explanation_summary: str = Field(min_length=1)
    event_ids_used: list[str] = Field(default_factory=list)

    @field_validator("evaluated_at_utc", "window_start_utc", "window_end_utc")
    @classmethod
    def _normalize_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Timestamp must include timezone information.")
        return value.astimezone(timezone.utc)
