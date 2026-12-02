"""Event ID and semantic evidence deduplication (AX-105)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ai_engine.fusion.normalizer import NormalizedEvent
from ai_engine.fusion.schemas import DuplicateStatus


class EventDeduplicator:
    """Prevents retries and duplicate evidence from inflating risk scores."""

    def __init__(
        self,
        *,
        ttl_seconds: float = 900.0,
        max_entries: int = 10_000,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive.")
        if max_entries <= 0:
            raise ValueError("max_entries must be positive.")
        self._ttl = timedelta(seconds=ttl_seconds)
        self._max_entries = max_entries
        self._seen_event_ids: dict[str, datetime] = {}
        self._seen_fingerprints: dict[str, datetime] = {}

    def check_and_register(
        self,
        normalized: NormalizedEvent,
        *,
        now_utc: datetime | None = None,
    ) -> DuplicateStatus:
        """Return duplicate classification; register event if unique."""
        reference_now = (now_utc or normalized.event.ingest_time_utc).astimezone(timezone.utc)
        self._evict_expired(reference_now)

        event_id = normalized.event.event_id
        fingerprint = normalized.evidence_fingerprint

        if event_id in self._seen_event_ids:
            return DuplicateStatus.DUPLICATE_EVENT_ID
        if fingerprint in self._seen_fingerprints:
            return DuplicateStatus.DUPLICATE_EVIDENCE

        self._evict_if_full()
        self._seen_event_ids[event_id] = reference_now
        self._seen_fingerprints[fingerprint] = reference_now
        return DuplicateStatus.UNIQUE

    def reset(self) -> None:
        """Clear tracked IDs and fingerprints."""
        self._seen_event_ids.clear()
        self._seen_fingerprints.clear()

    def _evict_expired(self, reference_now: datetime) -> None:
        cutoff = reference_now - self._ttl
        expired_ids = [eid for eid, ts in self._seen_event_ids.items() if ts < cutoff]
        for eid in expired_ids:
            del self._seen_event_ids[eid]

        expired_fps = [fp for fp, ts in self._seen_fingerprints.items() if ts < cutoff]
        for fp in expired_fps:
            del self._seen_fingerprints[fp]

    def _evict_if_full(self) -> None:
        while len(self._seen_event_ids) >= self._max_entries:
            oldest_key = next(iter(self._seen_event_ids))
            del self._seen_event_ids[oldest_key]
        while len(self._seen_fingerprints) >= self._max_entries:
            oldest_fp = next(iter(self._seen_fingerprints))
            del self._seen_fingerprints[oldest_fp]
