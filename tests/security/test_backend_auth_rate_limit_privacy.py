"""Security tests for backend JWT auth, scopes, rate limiting, and log redaction (AX-902)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.config import BackendSettings
from backend.app.main import create_app
from backend.app.security.redaction import redact_sensitive_dict
from tests.integration.asgi_helper import AsgiClient


@pytest.mark.security
def test_backend_rejects_unauthenticated_expired_and_unauthorized_requests() -> None:
    settings = BackendSettings(
        environment="test",
        database_url="sqlite:///:memory:",
        auth_signing_secret="test-signing-secret-must-be-32-chars",
        rate_limit_max_requests=2,
        rate_limit_window_seconds=60.0,
    )
    app = create_app(settings=settings)
    client = AsgiClient(app)

    # 1. Missing bearer token -> 401
    r_no_auth = client.post("/v1/fusion/evaluate", json={"correlation_id": "c1"})
    assert r_no_auth.status_code == 401

    # 2. Expired token -> 401
    expired_tok = app.state.container.token_manager.issue_token(
        subject_id="u1",
        device_id="d1",
        ttl_minutes=-5,
        now_utc=datetime.now(timezone.utc) - timedelta(minutes=10),
    )
    r_exp = client.post(
        "/v1/fusion/evaluate",
        json={"correlation_id": "c1"},
        headers={"Authorization": f"Bearer {expired_tok}"},
    )
    assert r_exp.status_code == 401

    # 3. Valid token missing required scope -> 403
    limited_tok = app.state.container.token_manager.issue_token(
        subject_id="u1",
        device_id="d1",
        scopes=("url:inspect",),
    )
    r_forbidden = client.post(
        "/v1/fusion/evaluate",
        json={"correlation_id": "c1"},
        headers={"Authorization": f"Bearer {limited_tok}"},
    )
    assert r_forbidden.status_code == 403

    # 4. Rate limit enforcement -> 429 on 3rd request
    url_headers = {"Authorization": f"Bearer {limited_tok}"}
    assert (
        client.post(
            "/v1/url/inspect", json={"url": "https://example.com"}, headers=url_headers
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/v1/url/inspect", json={"url": "https://example.org"}, headers=url_headers
        ).status_code
        == 200
    )
    r_rate = client.post(
        "/v1/url/inspect", json={"url": "https://example.net"}, headers=url_headers
    )
    assert r_rate.status_code == 429
    app.state.container.store.close()


@pytest.mark.security
def test_log_redaction_and_privacy_rejection_on_events_api() -> None:
    settings = BackendSettings(
        environment="test",
        database_url="sqlite:///:memory:",
        auth_signing_secret="test-signing-secret-must-be-32-chars",
    )
    app = create_app(settings=settings)
    client = AsgiClient(app)
    token = app.state.container.token_manager.issue_token(
        subject_id="u-priv",
        device_id="d-priv",
    )
    headers = {"Authorization": f"Bearer {token}"}

    # Prohibited payload rejected with 400 and audited safely
    bad_event = {
        "event_id": "evt-bad-priv",
        "schema_version": "1.0.0",
        "event_type": "SPEAKER_VERIFICATION",
        "source_module": "ecapa_tdnn",
        "event_time_utc": "2026-11-26T10:00:00Z",
        "ingest_time_utc": "2026-11-26T10:00:01Z",
        "confidence": 0.9,
        "risk_score": 0.1,
        "model_version": "v1",
        "status": "MATCH",
        "quality_status": "OK",
        "evidence_reference": "ref-1",
        "privacy_classification": "PSEUDONYMIZED_RISK",
        "attributes": {"otp_code": "123456"},
    }
    res = client.post("/v1/events", json=bad_event, headers=headers)
    assert res.status_code == 400
    assert res.json()["detail"]["error_code"] == "PRIVACY_POLICY_VIOLATION"
    assert app.state.container.store.count_audit_logs(subject_id="u-priv") == 1

    redacted = redact_sensitive_dict(
        {
            "authorization": "Bearer secret",
            "nested": {"embedding": [0.1, 0.2], "otp": "999999", "safe": "ok"},
        }
    )
    assert redacted["authorization"] == "[REDACTED]"
    assert redacted["nested"]["embedding"] == "[REDACTED]"
    assert redacted["nested"]["otp"] == "[REDACTED]"
    assert redacted["nested"]["safe"] == "ok"
    app.state.container.store.close()
