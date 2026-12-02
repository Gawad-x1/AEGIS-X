"""Unit tests for sliding window, late events, and deduplication (AX-103 / AX-104 / AX-105)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from ai_engine.fusion import (
    BaselineFusionEngine,
    DuplicateStatus,
    EventIngestor,
    EventNormalizer,
    SlidingWindowStore,
    WindowInsertionStatus,
)


def _make_norm(
    *,
    event_id: str,
    event_time: datetime,
    ingest_time: datetime,
    risk_score: float = 0.7,
    evidence_ref: str = "ev-ref-default",
    correlation_id: str = "corr-win",
) -> object:
    ingestor = EventIngestor()
    normalizer = EventNormalizer()
    ev = ingestor.ingest(
        {
            "event_id": event_id,
            "schema_version": "1.0.0",
            "event_type": "URL_INSPECTION",
            "source_module": "smart_url_inspector",
            "event_time_utc": event_time,
            "ingest_time_utc": ingest_time,
            "confidence": 0.85,
            "risk_score": risk_score,
            "model_version": "url-lex-v1",
            "status": "SUSPICIOUS",
            "quality_status": "NOT_APPLICABLE",
            "evidence_reference": evidence_ref,
            "privacy_classification": "PSEUDONYMIZED_RISK",
            "correlation_id": correlation_id,
        }
    )
    return normalizer.normalize(ev)


@pytest.mark.unit
def test_sliding_window_boundary_and_expiration() -> None:
    store = SlidingWindowStore(window_seconds=60.0, late_arrival_grace_seconds=10.0)
    t0 = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)

    store.insert(
        _make_norm(
            event_id="e-boundary",
            event_time=t0,
            ingest_time=t0,
            evidence_ref="ref-boundary",
        )  # type: ignore[arg-type]
    )
    store.insert(
        _make_norm(
            event_id="e-latest",
            event_time=t0 + timedelta(seconds=60),
            ingest_time=t0 + timedelta(seconds=60),
            evidence_ref="ref-latest",
        )  # type: ignore[arg-type]
    )

    # Exactly on boundary (t0 == ref - 60s) must still be active
    active_at_60 = store.get_active_entries(
        "corr-win", reference_time_utc=t0 + timedelta(seconds=60)
    )
    assert [e.normalized.event.event_id for e in active_at_60] == ["e-boundary", "e-latest"]

    # 1 second later (t0 < ref - 60s), e-boundary expires
    active_at_61 = store.get_active_entries(
        "corr-win", reference_time_utc=t0 + timedelta(seconds=61)
    )
    assert [e.normalized.event.event_id for e in active_at_61] == ["e-latest"]


@pytest.mark.unit
def test_late_event_within_window_vs_expired_late_and_future_skew() -> None:
    store = SlidingWindowStore(
        window_seconds=60.0,
        late_arrival_grace_seconds=15.0,
        max_future_skew_seconds=20.0,
    )
    t_now = datetime(2026, 11, 26, 10, 5, 0, tzinfo=timezone.utc)

    # Advance watermark to t_now
    r1 = store.insert(
        _make_norm(
            event_id="e-head",
            event_time=t_now,
            ingest_time=t_now,
            evidence_ref="ref-head",
        )  # type: ignore[arg-type]
    )
    assert r1.status == WindowInsertionStatus.ACCEPTED

    # Late event 30s earlier than watermark -> accepted deterministically in sorted order
    r_late = store.insert(
        _make_norm(
            event_id="e-late-valid",
            event_time=t_now - timedelta(seconds=30),
            ingest_time=t_now + timedelta(seconds=2),
            evidence_ref="ref-late-valid",
        )  # type: ignore[arg-type]
    )
    assert r_late.status == WindowInsertionStatus.ACCEPTED_LATE
    assert r_late.is_late is True
    active = store.get_active_entries("corr-win", reference_time_utc=t_now)
    assert [e.normalized.event.event_id for e in active] == ["e-late-valid", "e-head"]

    # Too old (beyond window 60s + grace 15s = 75s) -> rejected deterministically
    r_expired = store.insert(
        _make_norm(
            event_id="e-too-old",
            event_time=t_now - timedelta(seconds=80),
            ingest_time=t_now + timedelta(seconds=3),
            evidence_ref="ref-too-old",
        )  # type: ignore[arg-type]
    )
    assert r_expired.status == WindowInsertionStatus.REJECTED_EXPIRED_LATE

    # Excessive future skew (> 20s ahead of ingest_time) -> rejected
    r_skew = store.insert(
        _make_norm(
            event_id="e-future",
            event_time=t_now + timedelta(seconds=45),
            ingest_time=t_now,
            evidence_ref="ref-future",
        )  # type: ignore[arg-type]
    )
    assert r_skew.status == WindowInsertionStatus.REJECTED_FUTURE_SKEW


@pytest.mark.unit
def test_deduplication_prevents_retry_score_inflation() -> None:
    engine = BaselineFusionEngine()
    t0 = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)

    base_payload = {
        "event_id": "evt-dup-1",
        "schema_version": "1.0.0",
        "event_type": "URL_INSPECTION",
        "source_module": "smart_url_inspector",
        "event_time_utc": t0,
        "ingest_time_utc": t0,
        "confidence": 0.7,
        "risk_score": 0.45,
        "model_version": "url-lex-v1",
        "status": "SUSPICIOUS",
        "quality_status": "NOT_APPLICABLE",
        "evidence_reference": "url-dup-ref",
        "privacy_classification": "PSEUDONYMIZED_RISK",
        "correlation_id": "corr-dup",
    }

    res1 = engine.ingest(base_payload)
    assert res1.accepted is True
    assert res1.window_result.duplicate_status == DuplicateStatus.UNIQUE
    decision1 = engine.evaluate("corr-dup", reference_time_utc=t0)

    # Exact retry with same event_id
    res2 = engine.ingest(base_payload)
    assert res2.accepted is False
    assert res2.window_result.duplicate_status == DuplicateStatus.DUPLICATE_EVENT_ID

    # Retry with new event_id but identical evidence
    retry_new_id = dict(base_payload, event_id="evt-dup-2", ingest_time_utc=t0 + timedelta(seconds=5))
    res3 = engine.ingest(retry_new_id)
    assert res3.accepted is False
    assert res3.window_result.duplicate_status == DuplicateStatus.DUPLICATE_EVIDENCE

    decision2 = engine.evaluate("corr-dup", reference_time_utc=t0)
    assert decision2.aggregated_risk_score == decision1.aggregated_risk_score
    assert decision2.event_ids_used == ["evt-dup-1"]
