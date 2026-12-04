"""Typed internal module protocols for AEGIS-X (AX-005).

All AI, audio, URL, and fusion modules communicate through these typed
interfaces and emit canonical `SecurityEvent` / `FusionDecision` contracts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Protocol, runtime_checkable

from ai_engine.fusion.schemas import (
    EventStatus,
    FusionDecision,
    QualityStatus,
    SecurityEvent,
)


@dataclass(frozen=True)
class AudioQualityReport:
    """Result of non-biometric audio quality checks (AX-204)."""

    quality_status: QualityStatus
    duration_seconds: float
    sample_rate_hz: int
    channel_count: int
    snr_db: float | None
    clipping_ratio: float
    warnings: tuple[str, ...] = ()
    silence_ratio: float = 0.0
    insufficient_quality_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class SpeakerVerificationResult:
    """Output contract for ECAPA-TDNN speaker verification (Phase 3)."""

    status: EventStatus
    similarity_score: float | None
    threshold_applied: float | None
    calibration_id: str
    quality_status: QualityStatus
    model_version: str
    explanation: str
    speaker_state: str | None = None
    calibrated_confidence: float | None = None


@dataclass(frozen=True)
class AntiSpoofResult:
    """Output contract for AASIST / RawNet2 anti-spoofing (Phase 4)."""

    status: EventStatus
    spoof_score: float | None
    model_version: str
    supported_categories: tuple[str, ...]
    quality_warnings: tuple[str, ...]
    explanation: str
    calibrated_confidence: float | None = None


@dataclass(frozen=True)
class LivenessChallengeResult:
    """Output contract for challenge-response liveness (Phase 5)."""

    challenge_id: str
    status: EventStatus
    confidence: float | None
    expires_at_utc: datetime
    limitations_note: str
    explanation: str


class UrlDecisionState(StrEnum):
    """Canonical four-state URL security decision (UNKNOWN never aliases SAFE)."""

    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"
    UNKNOWN = "UNKNOWN"


class OnlineInspectionStatus(StrEnum):
    """Explicit remote deep-inspection lifecycle state."""

    NOT_CHECKED = "not_checked"
    INCONCLUSIVE = "inconclusive"
    UNAVAILABLE = "unavailable"
    CHECKED = "checked"


@dataclass(frozen=True)
class UrlInspectionResult:
    """Output contract for SmartURLInspector (Hybrid Local + Online URL Intelligence)."""

    canonical_url: str
    status: EventStatus
    risk_score: float | None
    indicators: tuple[str, ...]
    redirect_chain: tuple[str, ...]
    explanation: str
    decision: UrlDecisionState = UrlDecisionState.UNKNOWN
    confidence: float | None = None
    reason_code: str = "URL_INSUFFICIENT_EVIDENCE"
    online_status: OnlineInspectionStatus = OnlineInspectionStatus.NOT_CHECKED
    inspection_source: str = "local_static"
    timestamp_utc: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    provider_statuses: tuple[dict[str, object], ...] = ()
    redirect_loop_detected: bool = False
    cache_hit: bool = False


@runtime_checkable
class SpeakerVerifier(Protocol):
    """Protocol for ECAPA-TDNN or compatible speaker verifiers."""

    def verify(
        self,
        waveform_mono_16khz: list[float],
        enrolled_template_id: str,
    ) -> SpeakerVerificationResult:
        """Verify audio against an encrypted enrolled voice template."""


@runtime_checkable
class AntiSpoofDetector(Protocol):
    """Protocol for AASIST or comparison anti-spoof models."""

    def predict(self, waveform_mono_16khz: list[float]) -> AntiSpoofResult:
        """Score an utterance for synthetic or replay artifacts."""


@runtime_checkable
class UrlInspector(Protocol):
    """Protocol for SSRF-safe URL intelligence adapters."""

    def inspect(self, raw_url: str, *, allow_sandbox_fetch: bool = False) -> UrlInspectionResult:
        """Canonicalize, safely resolve, and classify a submitted URL."""


@runtime_checkable
class RiskFusionEngine(Protocol):
    """Protocol for order-agnostic cross-modal risk fusion engines."""

    def ingest(self, payload: SecurityEvent | dict[str, object] | str) -> object:
        """Validate, normalize, deduplicate, and store an incoming event."""

    def evaluate(
        self,
        correlation_id: str | None = None,
        *,
        reference_time_utc: datetime | None = None,
    ) -> FusionDecision:
        """Evaluate active window events into an explained FusionDecision."""
