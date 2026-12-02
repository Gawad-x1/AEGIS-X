"""Sliding time window and deterministic late-event handling (AX-103 / AX-104)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from ai_engine.fusion.deduplicator import EventDeduplicator
from ai_engine.fusion.normalizer import NormalizedEvent
from ai_engine.fusion.schemas import DuplicateStatus


class WindowInsertionStatus(StrEnum):
    ACCEPTED = "ACCEPTED"
    ACCEPTED_LATE = "ACCEPTED_LATE"
    REJECTED_EXPIRED_LATE = "REJECTED_EXPIRED_LATE"
    REJECTED_FUTURE_SKEW = "REJECTED_FUTURE_SKEW"
    DUPLICATE_EVENT_ID = "DUPLICATE_EVENT_ID"
    DUPLICATE_EVIDENCE = "DUPLICATE_EVIDENCE"


@dataclass(frozen=True)
class WindowEntry:
    """Stored event inside a sliding window bucket."""

    normalized: NormalizedEvent
    is_late: bool


@dataclass(frozen=True)
class WindowInsertionResult:
    """Outcome of attempting to insert a normalized event into the window."""

    status: WindowInsertionStatus
    duplicate_status: DuplicateStatus
    is_late: bool
    window_start_utc: datetime
    window_end_utc: datetime
    active_count: int


class SlidingWindowStore:
    """Maintains order-agnostic sliding windows per correlation key."""

    def __init__(
        self,
        *,
        window_seconds: float = 300.0,
        late_arrival_grace_seconds: float = 60.0,
        max_future_skew_seconds: float = 30.0,
        late_lag_threshold_seconds: float = 5.0,
        max_events_per_bucket: int = 500,
        deduplicator: EventDeduplicator | None = None,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive.")
        if late_arrival_grace_seconds < 0:
            raise ValueError("late_arrival_grace_seconds must be non-negative.")
        if max_future_skew_seconds < 0:
            raise ValueError("max_future_skew_seconds must be non-negative.")
        if max_events_per_bucket <= 0:
            raise ValueError("max_events_per_bucket must be positive.")

        self._window = timedelta(seconds=window_seconds)
        self._grace = timedelta(seconds=late_arrival_grace_seconds)
        self._max_future_skew = timedelta(seconds=max_future_skew_seconds)
        self._late_lag_threshold = timedelta(seconds=late_lag_threshold_seconds)
        self._max_events = max_events_per_bucket
        self._deduplicator = deduplicator or EventDeduplicator(
            ttl_seconds=window_seconds + late_arrival_grace_seconds + 300.0
        )
        self._buckets: dict[str, list[WindowEntry]] = {}
        self._watermarks: dict[str, datetime] = {}

    @property
    def window_seconds(self) -> float:
        return self._window.total_seconds()

    def insert(self, normalized: NormalizedEvent) -> WindowInsertionResult:
        """Insert a normalized event with deduplication, skew, and late-event guards."""
        key = normalized.correlation_key
        event = normalized.event
        event_time = event.event_time_utc
        ingest_time = event.ingest_time_utc

        if normalized.clock_skew_seconds > self._max_future_skew.total_seconds():
            ref = self._watermarks.get(key, ingest_time)
            return WindowInsertionResult(
                status=WindowInsertionStatus.REJECTED_FUTURE_SKEW,
                duplicate_status=DuplicateStatus.UNIQUE,
                is_late=False,
                window_start_utc=ref - self._window,
                window_end_utc=ref,
                active_count=len(self._buckets.get(key, ())),
            )

        prior_watermark = self._watermarks.get(key)
        candidate_watermark = (
            max(prior_watermark, event_time) if prior_watermark is not None else event_time
        )
        window_start = candidate_watermark - self._window
        grace_cutoff = window_start - self._grace

        if event_time < grace_cutoff:
            return WindowInsertionResult(
                status=WindowInsertionStatus.REJECTED_EXPIRED_LATE,
                duplicate_status=DuplicateStatus.UNIQUE,
                is_late=True,
                window_start_utc=window_start,
                window_end_utc=candidate_watermark,
                active_count=len(self._buckets.get(key, ())),
            )

        dup_status = self._deduplicator.check_and_register(normalized, now_utc=ingest_time)
        if dup_status == DuplicateStatus.DUPLICATE_EVENT_ID:
            return WindowInsertionResult(
                status=WindowInsertionStatus.DUPLICATE_EVENT_ID,
                duplicate_status=dup_status,
                is_late=False,
                window_start_utc=window_start,
                window_end_utc=candidate_watermark,
                active_count=len(self._buckets.get(key, ())),
            )
        if dup_status == DuplicateStatus.DUPLICATE_EVIDENCE:
            return WindowInsertionResult(
                status=WindowInsertionStatus.DUPLICATE_EVIDENCE,
                duplicate_status=dup_status,
                is_late=False,
                window_start_utc=window_start,
                window_end_utc=candidate_watermark,
                active_count=len(self._buckets.get(key, ())),
            )

        is_out_of_order = prior_watermark is not None and event_time < prior_watermark
        has_ingest_lag = (ingest_time - event_time) > self._late_lag_threshold
        is_late = is_out_of_order or has_ingest_lag

        self._watermarks[key] = candidate_watermark
        bucket = self._buckets.setdefault(key, [])
        bucket.append(WindowEntry(normalized=normalized, is_late=is_late))
        # Canonical deterministic order independent of arrival sequence
        bucket.sort(key=lambda entry: (entry.normalized.event.event_time_utc, entry.normalized.event.event_id))

        self._prune_bucket(key, candidate_watermark)
        active = self.get_active_entries(key, reference_time_utc=candidate_watermark)

        status = WindowInsertionStatus.ACCEPTED_LATE if is_late else WindowInsertionStatus.ACCEPTED
        return WindowInsertionResult(
            status=status,
            duplicate_status=DuplicateStatus.UNIQUE,
            is_late=is_late,
            window_start_utc=window_start,
            window_end_utc=candidate_watermark,
            active_count=len(active),
        )

    def get_active_entries(
        self,
        correlation_id: str | None = None,
        *,
        reference_time_utc: datetime | None = None,
    ) -> tuple[WindowEntry, ...]:
        """Return canonically sorted entries strictly inside [ref - window, ref + skew]."""
        key = correlation_id.strip() if correlation_id and correlation_id.strip() else "__global__"
        bucket = self._buckets.get(key, [])
        if not bucket and reference_time_utc is None:
            return ()

        ref_time = (
            reference_time_utc.astimezone(timezone.utc)
            if reference_time_utc is not None
            else self._watermarks.get(key)
        )
        if ref_time is None:
            return ()

        cutoff = ref_time - self._window
        upper_bound = ref_time + self._max_future_skew

        active = [
            entry
            for entry in bucket
            if cutoff <= entry.normalized.event.event_time_utc <= upper_bound
        ]
        active.sort(
            key=lambda entry: (entry.normalized.event.event_time_utc, entry.normalized.event.event_id)
        )
        return tuple(active)

    def get_window_bounds(
        self,
        correlation_id: str | None = None,
        *,
        reference_time_utc: datetime | None = None,
    ) -> tuple[datetime, datetime]:
        """Return (window_start_utc, window_end_utc) for a correlation key."""
        key = correlation_id.strip() if correlation_id and correlation_id.strip() else "__global__"
        end_time = (
            reference_time_utc.astimezone(timezone.utc)
            if reference_time_utc is not None
            else self._watermarks.get(key, datetime.now(timezone.utc))
        )
        return (end_time - self._window, end_time)

    def _prune_bucket(self, key: str, reference_time: datetime) -> None:
        bucket = self._buckets.get(key)
        if not bucket:
            return
        retention_cutoff = reference_time - self._window - self._grace
        kept = [
            entry
            for entry in bucket
            if entry.normalized.event.event_time_utc >= retention_cutoff
        ]
        if len(kept) > self._max_events:
            kept = kept[-self._max_events :]
        self._buckets[key] = kept

    def clear(self, correlation_id: str | None = None) -> None:
        """Clear all window buckets or a specific correlation bucket."""
        if correlation_id is None:
            self._buckets.clear()
            self._watermarks.clear()
            self._deduplicator.reset()
            return
        key = correlation_id.strip() if correlation_id.strip() else "__global__"
        self._buckets.pop(key, None)
        self._watermarks.pop(key, None)
