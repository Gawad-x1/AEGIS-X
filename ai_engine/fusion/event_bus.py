"""Event-driven security bus with schema validation, dedupe, and subscriber error isolation."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable

from ai_engine.fusion.deduplicator import EventDeduplicator
from ai_engine.fusion.ingestion import EventIngestor
from ai_engine.fusion.normalizer import EventNormalizer, NormalizedEvent
from ai_engine.fusion.schemas import DuplicateStatus, EventType, SecurityEvent

EventSubscriber = Callable[[NormalizedEvent], None]


@dataclass(frozen=True)
class EventPublishResult:
    """Outcome of publishing a single SecurityEvent to AegisEventBus."""

    event_id: str
    accepted: bool
    duplicate_status: DuplicateStatus
    dispatched_subscribers: int
    subscriber_failures: dict[str, str] = field(default_factory=dict)
    validation_error: str | None = None

    @property
    def had_subscriber_failure(self) -> bool:
        return bool(self.subscriber_failures)


@dataclass
class _SubscriberRecord:
    subscriber_id: str
    callback: EventSubscriber
    event_types: frozenset[EventType] | None = None


class AegisEventBus:
    """Independent event bus dispatching validated events with per-subscriber error isolation."""

    def __init__(
        self,
        *,
        ingestor: EventIngestor | None = None,
        normalizer: EventNormalizer | None = None,
        deduplicator: EventDeduplicator | None = None,
    ) -> None:
        self._ingestor = ingestor or EventIngestor()
        self._normalizer = normalizer or EventNormalizer()
        self._deduplicator = deduplicator or EventDeduplicator()
        self._subscribers: list[_SubscriberRecord] = []
        self._published_count = 0
        self._suppressed_duplicate_count = 0

    @property
    def published_count(self) -> int:
        return self._published_count

    @property
    def suppressed_duplicate_count(self) -> int:
        return self._suppressed_duplicate_count

    def subscribe(
        self,
        subscriber_id: str,
        callback: EventSubscriber,
        *,
        event_types: frozenset[EventType] | None = None,
    ) -> None:
        self._subscribers.append(
            _SubscriberRecord(
                subscriber_id=subscriber_id,
                callback=callback,
                event_types=event_types,
            )
        )

    def unsubscribe(self, subscriber_id: str) -> None:
        self._subscribers = [s for s in self._subscribers if s.subscriber_id != subscriber_id]

    def publish(
        self,
        payload: SecurityEvent | dict[str, Any] | str,
        *,
        default_ingest_time_utc: datetime | None = None,
    ) -> EventPublishResult:
        """Validate, normalize, deduplicate, and dispatch with strict subscriber isolation."""
        try:
            event = self._ingestor.ingest(
                payload, default_ingest_time_utc=default_ingest_time_utc
            )
            normalized = self._normalizer.normalize(event)
        except Exception as exc:
            raw_id = (
                payload.event_id
                if isinstance(payload, SecurityEvent)
                else (str(payload.get("event_id", "unknown")) if isinstance(payload, dict) else "unknown")
            )
            return EventPublishResult(
                event_id=raw_id,
                accepted=False,
                duplicate_status=DuplicateStatus.UNIQUE,
                dispatched_subscribers=0,
                validation_error=f"{type(exc).__name__}: {exc}",
            )

        dup = self._deduplicator.check_and_register(
            normalized, now_utc=normalized.event.ingest_time_utc
        )
        if dup != DuplicateStatus.UNIQUE:
            self._suppressed_duplicate_count += 1
            return EventPublishResult(
                event_id=normalized.event.event_id,
                accepted=False,
                duplicate_status=dup,
                dispatched_subscribers=0,
            )

        self._published_count += 1
        dispatched = 0
        failures: dict[str, str] = {}
        for sub in list(self._subscribers):
            if sub.event_types is not None and normalized.event.event_type not in sub.event_types:
                continue
            dispatched += 1
            try:
                sub.callback(normalized)
            except Exception as exc:  # noqa: BLE001 - intentional subscriber error isolation
                failures[sub.subscriber_id] = f"{type(exc).__name__}: {exc}"

        return EventPublishResult(
            event_id=normalized.event.event_id,
            accepted=True,
            duplicate_status=DuplicateStatus.UNIQUE,
            dispatched_subscribers=dispatched,
            subscriber_failures=failures,
        )
