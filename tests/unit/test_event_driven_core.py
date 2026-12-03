"""Unit tests for Phase 2 event-driven core components (AX-201..AX-206)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ai_engine.fusion.alerts import AlertManager, AlertSeverity
from ai_engine.fusion.engine import BaselineFusionEngine
from ai_engine.fusion.event_bus import AegisEventBus
from ai_engine.fusion.schemas import (
    AlertState,
    DuplicateStatus,
    EventStatus,
    EventType,
    PrivacyClassification,
    QualityStatus,
    RiskLevel,
    SecurityEvent,
)


def _utc(offset_seconds: int = 0) -> datetime:
    base = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    return base + timedelta(seconds=offset_seconds)


def test_event_bus_validation_dedupe_and_subscriber_isolation() -> None:
    bus = AegisEventBus()
    received_by_a: list[str] = []
    received_by_c: list[str] = []

    def sub_a(ev) -> None:
        received_by_a.append(ev.event.event_id)

    def broken_sub(_ev) -> None:
        raise RuntimeError("simulated subscriber crash")

    def sub_c(ev) -> None:
        received_by_c.append(ev.event.event_id)

    bus.subscribe("healthy_a", sub_a)
    bus.subscribe("broken_b", broken_sub)
    bus.subscribe("healthy_c", sub_c)

    # 1. Invalid payload rejected safely before dispatch
    invalid_res = bus.publish(
        {
            "event_id": "bad-evt-1",
            "event_type": "AUDIO_ANTI_SPOOF",
            "source_module": "aasist_onnx_mobile",
            "event_time_utc": "2026-06-01T12:00:00Z",
            "ingest_time_utc": "2026-06-01T12:00:00Z",
            "risk_score": 0.9,
            "model_version": "1.0",
            "status": "MODEL_UNAVAILABLE",
            "quality_status": "OK",
            "evidence_reference": "test",
            "privacy_classification": "PSEUDONYMIZED_RISK",
        }
    )
    assert not invalid_res.accepted
    assert invalid_res.validation_error is not None
    assert invalid_res.dispatched_subscribers == 0

    # 2. Valid event dispatches to healthy subscribers even when broken_b throws
    ev = SecurityEvent(
        event_id="evt-bus-001",
        event_type=EventType.URL_INSPECTION,
        source_module="mobile_url_classifier",
        event_time_utc=_utc(0),
        ingest_time_utc=_utc(0),
        confidence=0.92,
        risk_score=0.92,
        model_version="url-lr-v1",
        status=EventStatus.MALICIOUS,
        quality_status=QualityStatus.NOT_APPLICABLE,
        evidence_reference="https://phishing.example.invalid/login",
        privacy_classification=PrivacyClassification.PSEUDONYMIZED_RISK,
        correlation_id="corr-bus-1",
    )
    res = bus.publish(ev)
    assert res.accepted
    assert res.duplicate_status == DuplicateStatus.UNIQUE
    assert res.had_subscriber_failure
    assert "broken_b" in res.subscriber_failures
    assert res.dispatched_subscribers == 3
    assert received_by_a == ["evt-bus-001"]
    assert received_by_c == ["evt-bus-001"]

    # 3. Duplicate event ID suppressed cleanly
    dup_res = bus.publish(ev)
    assert not dup_res.accepted
    assert dup_res.duplicate_status == DuplicateStatus.DUPLICATE_EVENT_ID
    assert bus.suppressed_duplicate_count == 1
    assert bus.published_count == 1


def test_unknown_url_risk_calibration_prevents_high_inflation() -> None:
    engine = BaselineFusionEngine()

    # Case A: offline UNKNOWN URL without structural indicators (raw prob 0.668879 < 0.675)
    ev_no_ind = SecurityEvent(
        event_id="evt-unknown-clean",
        event_type=EventType.URL_INSPECTION,
        source_module="mobile_url_classifier",
        event_time_utc=_utc(10),
        ingest_time_utc=_utc(10),
        confidence=None,
        risk_score=0.668879,
        model_version="logistic_charngram_v1",
        status=EventStatus.UNKNOWN,
        quality_status=QualityStatus.NOT_APPLICABLE,
        evidence_reference="https://www.htmhell.dev/adventcalendar/2026/21/",
        privacy_classification=PrivacyClassification.PSEUDONYMIZED_RISK,
        correlation_id="corr-unknown-clean",
        attributes={"indicator_count": 0},
    )
    engine.ingest(ev_no_ind)
    decision_clean = engine.evaluate(
        correlation_id="corr-unknown-clean",
        reference_time_utc=_utc(11),
    )
    assert decision_clean.risk_level == RiskLevel.LOW
    assert decision_clean.aggregated_risk_score is not None
    assert decision_clean.aggregated_risk_score <= 0.30
    assert any(u.startswith("UNKNOWN_URL_RISK_CAPPED") for u in decision_clean.uncertainties)

    # Case B: UNKNOWN URL with structural indicators -> calibrated MEDIUM (never HIGH)
    ev_with_ind = SecurityEvent(
        event_id="evt-unknown-ind",
        event_type=EventType.URL_INSPECTION,
        source_module="mobile_url_classifier",
        event_time_utc=_utc(20),
        ingest_time_utc=_utc(20),
        confidence=0.50,
        risk_score=0.670,
        model_version="logistic_charngram_v1",
        status=EventStatus.UNKNOWN,
        quality_status=QualityStatus.NOT_APPLICABLE,
        evidence_reference="http://unknown-portal-check.org/auth",
        privacy_classification=PrivacyClassification.PSEUDONYMIZED_RISK,
        correlation_id="corr-unknown-ind",
        attributes={"indicator_count": 2},
    )
    engine.ingest(ev_with_ind)
    decision_ind = engine.evaluate(
        correlation_id="corr-unknown-ind",
        reference_time_utc=_utc(21),
    )
    assert decision_ind.risk_level == RiskLevel.MEDIUM
    assert decision_ind.aggregated_risk_score is not None
    assert decision_ind.aggregated_risk_score < 0.65
    assert any(u.startswith("UNKNOWN_URL_RISK_CAPPED") for u in decision_ind.uncertainties)

    # Case C: Confirmed MALICIOUS URL stays CRITICAL
    ev_mal = SecurityEvent(
        event_id="evt-malicious",
        event_type=EventType.URL_INSPECTION,
        source_module="mobile_url_classifier",
        event_time_utc=_utc(30),
        ingest_time_utc=_utc(30),
        confidence=0.95,
        risk_score=0.92,
        model_version="logistic_charngram_v1",
        status=EventStatus.MALICIOUS,
        quality_status=QualityStatus.NOT_APPLICABLE,
        evidence_reference="http://allegrolokalnie.oferta-specjalna8734.cfd/item",
        privacy_classification=PrivacyClassification.PSEUDONYMIZED_RISK,
        correlation_id="corr-mal",
    )
    engine.ingest(ev_mal)
    decision_mal = engine.evaluate(
        correlation_id="corr-mal",
        reference_time_utc=_utc(31),
    )
    assert decision_mal.risk_level == RiskLevel.CRITICAL


def test_alert_manager_immediate_events_dismissal_and_escalation() -> None:
    mgr = AlertManager(cooldown_seconds=120)

    ev_unknown = SecurityEvent(
        event_id="evt-imm-unknown",
        event_type=EventType.URL_INSPECTION,
        source_module="mobile_url_classifier",
        event_time_utc=_utc(0),
        ingest_time_utc=_utc(0),
        confidence=None,
        risk_score=0.22,
        model_version="url-v1",
        status=EventStatus.UNKNOWN,
        quality_status=QualityStatus.NOT_APPLICABLE,
        evidence_reference="https://htmhell.dev/adventcalendar/2026/21/",
        privacy_classification=PrivacyClassification.PSEUDONYMIZED_RISK,
        correlation_id="corr-imm-1",
    )
    assert AlertSeverity.from_event(ev_unknown) == AlertSeverity.INFORMATIONAL
    t_info = mgr.process_event(ev_unknown, now_utc=_utc(0))
    assert not t_info.should_notify_user

    ev_high = SecurityEvent(
        event_id="evt-imm-high",
        event_type=EventType.URL_INSPECTION,
        source_module="mobile_url_classifier",
        event_time_utc=_utc(5),
        ingest_time_utc=_utc(5),
        confidence=0.72,
        risk_score=0.72,
        model_version="url-v1",
        status=EventStatus.SUSPICIOUS,
        quality_status=QualityStatus.NOT_APPLICABLE,
        evidence_reference="https://bit.ly/3xTest",
        privacy_classification=PrivacyClassification.PSEUDONYMIZED_RISK,
        correlation_id="corr-imm-2",
    )
    assert AlertSeverity.from_event(ev_high) == AlertSeverity.HIGH
    t_high = mgr.process_event(ev_high, now_utc=_utc(5))
    assert t_high.should_notify_user
    assert t_high.record.state == AlertState.NEW

    # Dismiss HIGH alert; repeated HIGH within cooldown stays suppressed
    mgr.dismiss("corr-imm-2", now_utc=_utc(10))
    t_repeat = mgr.process_event(ev_high, now_utc=_utc(30))
    assert not t_repeat.should_notify_user
    assert t_repeat.record.state == AlertState.DISMISSED

    # Severity escalates HIGH -> CRITICAL -> overrides dismissal immediately
    ev_crit = SecurityEvent(
        event_id="evt-imm-crit",
        event_type=EventType.AUDIO_ANTI_SPOOF,
        source_module="aasist_onnx_mobile",
        event_time_utc=_utc(35),
        ingest_time_utc=_utc(35),
        confidence=0.95,
        risk_score=0.95,
        model_version="aasist-v1",
        status=EventStatus.SPOOF_SUSPECTED,
        quality_status=QualityStatus.OK,
        evidence_reference="on-device-onnx",
        privacy_classification=PrivacyClassification.PSEUDONYMIZED_RISK,
        correlation_id="corr-imm-2",
    )
    t_esc = mgr.process_event(ev_crit, now_utc=_utc(35))
    assert t_esc.should_notify_user
    assert t_esc.record.state == AlertState.ESCALATED


def test_alert_manager_peer_signal_preserves_critical_alert() -> None:
    mgr = AlertManager(cooldown_seconds=120)
    ev_spoof = SecurityEvent(
        event_id="evt-spoof-keep",
        event_type=EventType.AUDIO_ANTI_SPOOF,
        source_module="aasist_onnx_mobile",
        event_time_utc=_utc(0),
        ingest_time_utc=_utc(0),
        confidence=0.94,
        risk_score=0.94,
        model_version="aasist-v1",
        status=EventStatus.SPOOF_SUSPECTED,
        quality_status=QualityStatus.OK,
        evidence_reference="on-device-onnx",
        privacy_classification=PrivacyClassification.PSEUDONYMIZED_RISK,
        correlation_id="corr-peer-voice",
    )
    t_crit = mgr.process_event(ev_spoof, now_utc=_utc(0))
    assert t_crit.should_notify_user
    assert t_crit.record.risk_level == RiskLevel.CRITICAL

    # Peer CHALLENGE_LIVENESS UNAVAILABLE in the same correlation_id must NOT expire CRITICAL alert
    ev_liveness = SecurityEvent(
        event_id="evt-live-keep",
        event_type=EventType.CHALLENGE_LIVENESS,
        source_module="local_asr_unavailable",
        event_time_utc=_utc(1),
        ingest_time_utc=_utc(1),
        confidence=None,
        risk_score=None,
        model_version="unavailable",
        status=EventStatus.UNAVAILABLE,
        quality_status=QualityStatus.OK,
        evidence_reference="offline-liveness-unavailable",
        privacy_classification=PrivacyClassification.PSEUDONYMIZED_RISK,
        correlation_id="corr-peer-voice",
    )
    t_peer = mgr.process_event(ev_liveness, now_utc=_utc(1))
    assert not t_peer.should_notify_user
    retained = mgr.get_alert("corr-peer-voice")
    assert retained is not None
    assert retained.risk_level == RiskLevel.CRITICAL
    assert retained.state == AlertState.NEW


def test_backend_service_container_and_api_publish_via_event_bus() -> None:
    from backend.app.core.config import BackendSettings
    from backend.app.main import create_app
    from tests.integration.asgi_helper import AsgiClient

    settings = BackendSettings(
        environment="test",
        database_url="sqlite:///:memory:",
        auth_signing_secret="test-signing-secret-must-be-32-chars",
    )
    app = create_app(settings=settings)
    client = AsgiClient(app)
    seen_ids: list[str] = []

    app.state.container.event_bus.subscribe(
        "audit_listener",
        lambda n: seen_ids.append(n.event.event_id),
    )
    app.state.container.event_bus.subscribe(
        "failing_listener",
        lambda _n: (_ for _ in ()).throw(RuntimeError("isolated listener crash")),
    )

    token = app.state.container.token_manager.issue_token(
        subject_id="u-bus",
        device_id="d-bus",
        scopes=("events:write", "url:inspect", "fusion:read"),
    )
    headers = {"Authorization": f"Bearer {token}"}

    # 1. URL inspection endpoint publishes through EventBus
    r_url = client.post(
        "/v1/url/inspect",
        json={"url": "https://www.htmhell.dev/adventcalendar/2026/21/", "correlation_id": "corr-api-1"},
        headers=headers,
    )
    assert r_url.status_code == 200
    assert app.state.container.event_bus.published_count == 1

    # 2. Direct /v1/events ingestion publishes through EventBus & triggers AlertManager
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    r_ev = client.post(
        "/v1/events",
        json={
            "event_id": "api-spoof-1",
            "event_type": "AUDIO_ANTI_SPOOF",
            "source_module": "aasist_backend",
            "event_time_utc": now_iso,
            "ingest_time_utc": now_iso,
            "confidence": 0.91,
            "risk_score": 0.91,
            "model_version": "aasist-1",
            "status": "SPOOF_SUSPECTED",
            "quality_status": "OK",
            "evidence_reference": "backend-audio",
            "privacy_classification": "PSEUDONYMIZED_RISK",
            "correlation_id": "corr-api-1",
        },
        headers=headers,
    )
    assert r_ev.status_code == 202
    assert r_ev.json()["accepted"] is True
    assert "api-spoof-1" in seen_ids
    assert app.state.container.event_bus.published_count == 2
    assert app.state.container.alert_manager.get_alert("corr-api-1") is not None
    assert app.state.container.alert_manager.get_alert("corr-api-1").risk_level == RiskLevel.CRITICAL

    app.state.container.store.close()


def test_security_event_secret_pattern_filtering_parity() -> None:
    import pytest
    from pydantic import ValidationError

    for leaky in (
        "otp=123456",
        "api_key=sk_live_secret999",
        "password=mysecretpass",
        "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "data:audio/wav;base64,UklGRg==",
    ):
        with pytest.raises(ValidationError):
            SecurityEvent(
                event_id="evt-leaky",
                event_type=EventType.URL_INSPECTION,
                source_module="mobile_url_classifier",
                event_time_utc=_utc(0),
                ingest_time_utc=_utc(0),
                risk_score=0.2,
                model_version="v1",
                status=EventStatus.UNKNOWN,
                quality_status=QualityStatus.NOT_APPLICABLE,
                evidence_reference=leaky,
                privacy_classification=PrivacyClassification.PSEUDONYMIZED_RISK,
            )
