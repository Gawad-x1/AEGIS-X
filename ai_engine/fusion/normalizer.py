"""Event normalization, UTC checks, clock-skew detection, and fingerprinting (AX-102)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json

from ai_engine.fusion.schemas import SecurityEvent


@dataclass(frozen=True)
class NormalizedEvent:
    """Canonical normalized event enriched with deterministic metadata."""

    event: SecurityEvent
    correlation_key: str
    evidence_fingerprint: str
    clock_skew_seconds: float
    clock_skew_detected: bool
    arrival_lag_seconds: float
    normalization_notes: tuple[str, ...]


class EventNormalizer:
    """Normalizes identifiers, UTC timestamps, and evidence fingerprints."""

    def __init__(self, *, future_skew_tolerance_seconds: float = 5.0) -> None:
        if future_skew_tolerance_seconds < 0:
            raise ValueError("future_skew_tolerance_seconds must be non-negative.")
        self._future_skew_tolerance_seconds = future_skew_tolerance_seconds

    def normalize(self, event: SecurityEvent) -> NormalizedEvent:
        """Produce a normalized canonical event with UTC guarantees and fingerprint."""
        notes: list[str] = []

        normalized_source = event.source_module.strip().lower()
        normalized_event_id = event.event_id.strip()
        normalized_corr = event.correlation_id.strip() if event.correlation_id else None
        if normalized_corr == "":
            normalized_corr = None

        event_utc = event.event_time_utc.astimezone(timezone.utc)
        ingest_utc = event.ingest_time_utc.astimezone(timezone.utc)

        if normalized_source != event.source_module:
            notes.append("SOURCE_MODULE_CANONICALIZED")
        if event.event_time_utc.utcoffset() != timezone.utc.utcoffset(None):
            notes.append("EVENT_TIME_CONVERTED_TO_UTC")
        if event.ingest_time_utc.utcoffset() != timezone.utc.utcoffset(None):
            notes.append("INGEST_TIME_CONVERTED_TO_UTC")

        canonical_event = event.model_copy(
            update={
                "event_id": normalized_event_id,
                "source_module": normalized_source,
                "correlation_id": normalized_corr,
                "event_time_utc": event_utc,
                "ingest_time_utc": ingest_utc,
            }
        )

        # Positive clock_skew_seconds means event_time_utc is ahead of ingest_time_utc.
        clock_skew_seconds = (event_utc - ingest_utc).total_seconds()
        clock_skew_detected = clock_skew_seconds > self._future_skew_tolerance_seconds
        if clock_skew_detected:
            notes.append("CLOCK_SKEW_DETECTED")

        arrival_lag_seconds = max(0.0, (ingest_utc - event_utc).total_seconds())
        correlation_key = normalized_corr or "__global__"
        fingerprint = self._compute_evidence_fingerprint(canonical_event, correlation_key)

        return NormalizedEvent(
            event=canonical_event,
            correlation_key=correlation_key,
            evidence_fingerprint=fingerprint,
            clock_skew_seconds=clock_skew_seconds,
            clock_skew_detected=clock_skew_detected,
            arrival_lag_seconds=arrival_lag_seconds,
            normalization_notes=tuple(notes),
        )

    @staticmethod
    def _compute_evidence_fingerprint(event: SecurityEvent, correlation_key: str) -> str:
        payload = {
            "correlation_key": correlation_key,
            "event_type": event.event_type.value,
            "source_module": event.source_module,
            "status": event.status.value,
            "quality_status": event.quality_status.value,
            "risk_score": event.risk_score,
            "evidence_reference": event.evidence_reference,
            "event_time_utc": event.event_time_utc.isoformat(),
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()
