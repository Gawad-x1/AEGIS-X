"""Unit tests for event ingestion and normalization (AX-101 / AX-102)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

import pytest

from ai_engine.fusion import (
    EventIngestionError,
    EventIngestor,
    EventNormalizer,
    IngestionErrorCode,
)


def _valid_raw_event(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "event_id": "  evt-norm-1  ",
        "schema_version": "1.0.0",
        "event_type": "URL_INSPECTION",
        "source_module": "  Smart_URL_Inspector ",
        "event_time_utc": "2026-11-26T12:00:00+02:00",
        "ingest_time_utc": "2026-11-26T10:00:02Z",
        "confidence": 0.85,
        "risk_score": 0.72,
        "model_version": "url-lex-v1",
        "status": "SUSPICIOUS",
        "quality_status": "NOT_APPLICABLE",
        "evidence_reference": "url-ref-1",
        "privacy_classification": "PSEUDONYMIZED_RISK",
        "correlation_id": "  corr-abc ",
    }
    base.update(overrides)
    return base


@pytest.mark.unit
def test_ingest_json_string_and_default_ingest_time() -> None:
    ingestor = EventIngestor()
    raw = _valid_raw_event()
    del raw["ingest_time_utc"]
    fallback = datetime(2026, 11, 26, 10, 0, 5, tzinfo=timezone.utc)

    event = ingestor.ingest(json.dumps(raw), default_ingest_time_utc=fallback)
    assert event.ingest_time_utc == fallback
    assert event.event_time_utc == datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("bad_payload", "expected_code"),
    [
        ("{not json", IngestionErrorCode.MALFORMED_PAYLOAD),
        ("[1, 2, 3]", IngestionErrorCode.MALFORMED_PAYLOAD),
        (_valid_raw_event(schema_version="2.0.0"), IngestionErrorCode.SCHEMA_VERSION_UNSUPPORTED),
        (
            _valid_raw_event(event_time_utc="2026-11-26T10:00:00"),
            IngestionErrorCode.VALIDATION_ERROR,
        ),
        (_valid_raw_event(risk_score=1.5), IngestionErrorCode.VALIDATION_ERROR),
        (
            _valid_raw_event(attributes={"raw_audio": "bytes"}),
            IngestionErrorCode.PRIVACY_POLICY_VIOLATION,
        ),
    ],
)
def test_ingestor_rejects_invalid_payloads_with_typed_errors(
    bad_payload: object, expected_code: IngestionErrorCode
) -> None:
    ingestor = EventIngestor()
    with pytest.raises(EventIngestionError) as exc_info:
        ingestor.ingest(bad_payload)  # type: ignore[arg-type]
    assert exc_info.value.error_code == expected_code


@pytest.mark.unit
def test_normalizer_converts_utc_canonicalizes_ids_and_flags_clock_skew() -> None:
    ingestor = EventIngestor()
    normalizer = EventNormalizer(future_skew_tolerance_seconds=5.0)

    # +02:00 12:00:30 == 10:00:30Z, which is 28s ahead of ingest 10:00:02Z
    ev = ingestor.ingest(_valid_raw_event(event_time_utc="2026-11-26T12:00:30+02:00"))
    norm = normalizer.normalize(ev)

    assert norm.event.source_module == "smart_url_inspector"
    assert norm.event.event_id == "evt-norm-1"
    assert norm.correlation_key == "corr-abc"
    assert norm.event.event_time_utc.tzinfo == timezone.utc
    assert norm.clock_skew_detected is True
    assert norm.clock_skew_seconds == pytest.approx(28.0)
    assert "CLOCK_SKEW_DETECTED" in norm.normalization_notes
    assert "SOURCE_MODULE_CANONICALIZED" in norm.normalization_notes


@pytest.mark.unit
def test_fingerprint_is_deterministic_across_different_event_ids() -> None:
    ingestor = EventIngestor()
    normalizer = EventNormalizer()

    ev1 = ingestor.ingest(_valid_raw_event(event_id="evt-retry-1"))
    ev2 = ingestor.ingest(
        _valid_raw_event(
            event_id="evt-retry-2",
            ingest_time_utc=(
                datetime(2026, 11, 26, 10, 0, 10, tzinfo=timezone.utc)
            ).isoformat(),
        )
    )

    n1 = normalizer.normalize(ev1)
    n2 = normalizer.normalize(ev2)
    assert n1.evidence_fingerprint == n2.evidence_fingerprint
    assert n2.arrival_lag_seconds == pytest.approx(10.0)
    assert timedelta(seconds=n2.arrival_lag_seconds) == timedelta(seconds=10)
