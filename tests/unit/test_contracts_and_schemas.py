"""Contract and cross-language schema parity tests (AX-004 / AX-005)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from ai_engine.contracts import RiskFusionEngine
from ai_engine.fusion import (
    BaselineFusionEngine,
    EventStatus,
    FusionDecision,
    SecurityEvent,
)
from backend.app.schemas.events import SecurityEvent as BackendSecurityEvent

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.unit
def test_canonical_json_schemas_and_openapi_parse() -> None:
    event_schema_path = REPO_ROOT / "contracts" / "schemas" / "security_event.schema.json"
    decision_schema_path = REPO_ROOT / "contracts" / "schemas" / "fusion_decision.schema.json"
    openapi_path = REPO_ROOT / "contracts" / "openapi" / "aegis_x_api.yaml"

    event_schema = json.loads(event_schema_path.read_text(encoding="utf-8"))
    decision_schema = json.loads(decision_schema_path.read_text(encoding="utf-8"))
    openapi_doc = yaml.safe_load(openapi_path.read_text(encoding="utf-8"))

    assert event_schema["title"] == "SecurityEvent"
    assert event_schema["properties"]["schema_version"]["const"] == "1.0.0"
    assert decision_schema["title"] == "FusionDecision"
    assert openapi_doc["openapi"] == "3.1.0"
    assert "/v1/events" in openapi_doc["paths"]
    assert "/v1/fusion/evaluate" in openapi_doc["paths"]
    assert "/v1/url/inspect" in openapi_doc["paths"]


@pytest.mark.unit
def test_parity_fixture_matches_python_and_backend_schemas() -> None:
    fixture_path = REPO_ROOT / "contracts" / "fixtures" / "events_parity_v1.json"
    event_schema = json.loads(
        (REPO_ROOT / "contracts" / "schemas" / "security_event.schema.json").read_text(
            encoding="utf-8"
        )
    )
    required_fields = set(event_schema["required"])
    allowed_fields = set(event_schema["properties"].keys())

    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    assert fixture["schema_version"] == "1.0.0"
    assert len(fixture["events"]) == 4

    for raw in fixture["events"]:
        ev = SecurityEvent.model_validate(raw)
        backend_ev = BackendSecurityEvent.model_validate(raw)
        assert ev == backend_ev

        wire = ev.to_canonical_dict()
        assert required_fields.issubset(wire.keys())
        assert set(wire.keys()).issubset(allowed_fields)


@pytest.mark.unit
def test_model_unavailable_forbids_fabricated_score() -> None:
    with pytest.raises(ValueError, match="must not fabricate confidence or risk_score"):
        SecurityEvent(
            event_id="evt-fake-score",
            event_type="AUDIO_ANTI_SPOOF",
            source_module="aasist",
            event_time_utc="2026-11-26T10:00:00Z",
            ingest_time_utc="2026-11-26T10:00:01Z",
            confidence=0.95,
            risk_score=0.05,
            model_version="unavailable",
            status=EventStatus.MODEL_UNAVAILABLE,
            quality_status="UNKNOWN",
            evidence_reference="missing-checkpoint",
            privacy_classification="INTERNAL_METADATA",
        )


@pytest.mark.unit
def test_baseline_engine_satisfies_risk_fusion_protocol() -> None:
    engine = BaselineFusionEngine()
    assert isinstance(engine, RiskFusionEngine)
    decision = engine.evaluate("corr-empty")
    assert isinstance(decision, FusionDecision)
