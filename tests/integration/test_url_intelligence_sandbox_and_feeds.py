"""Integration tests for live-style threat feeds, bounded HTTP sandbox, and production hardening."""

from __future__ import annotations

import httpx
import pytest

from ai_engine.fusion.schemas import EventStatus
from ai_engine.url import (
    BoundedHttpSandbox,
    CompositeThreatIntel,
    OpenPhishFeedAdapter,
    SmartURLInspector,
    ThreatIntelVerdict,
    UrlHausFeedAdapter,
    parse_and_canonicalize_url,
)
from backend.app.core.config import BackendSettings
from backend.app.main import create_app
from tests.integration.asgi_helper import AsgiClient


@pytest.mark.integration
def test_threat_intel_feeds_and_bounded_http_sandbox_without_execution() -> None:
    def _feed_handler(request: httpx.Request) -> httpx.Response:
        if "urlhaus" in str(request.url):
            return httpx.Response(
                200,
                text="# URLhaus feed\nhttps://malware-drop.example/payload.apk\n",
            )
        return httpx.Response(
            200,
            text="https://phish-portal.example/signin\n",
        )

    transport = httpx.MockTransport(_feed_handler)
    intel = CompositeThreatIntel(
        [
            UrlHausFeedAdapter(transport=transport),
            OpenPhishFeedAdapter(transport=transport),
        ]
    )

    # 1. Exact hit on URLhaus + host match on OpenPhish
    parsed_apk = parse_and_canonicalize_url("https://malware-drop.example/payload.apk")
    entries = intel.query_all(parsed_apk)
    assert any(
        e.source_name == "urlhaus" and e.verdict == ThreatIntelVerdict.MALICIOUS
        for e in entries
    )

    # 2. Failure safety on feed error -> LOOKUP_FAILED (never crashes inspector)
    failing_transport = httpx.MockTransport(
        lambda req: httpx.Response(503, text="upstream down")
    )
    failing_intel = CompositeThreatIntel([UrlHausFeedAdapter(transport=failing_transport)])
    err_entries = failing_intel.query_all(parsed_apk)
    assert err_entries[0].verdict == ThreatIntelVerdict.LOOKUP_FAILED

    # 3. BoundedHttpSandbox detects APK ZIP magic bytes & password phishing forms without execution
    def _sandbox_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith(".apk"):
            return httpx.Response(
                200,
                headers={"content-type": "application/vnd.android.package-archive"},
                content=b"PK\x03\x04fake-apk-bytes-never-executed",
            )
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text="<html><head><title>Verify Wallet</title></head><body><form><input type='password' name='pin'></form></body></html>",
        )

    sandbox = BoundedHttpSandbox(transport=httpx.MockTransport(_sandbox_handler))
    res_apk = sandbox.inspect_in_sandbox(parsed_apk)
    assert res_apk.executed_in_sandbox is True
    assert "SANDBOX_EXECUTABLE_ARTIFACT_DETECTED" in res_apk.indicators

    parsed_phish = parse_and_canonicalize_url("https://phish-portal.example/signin")
    res_pw = sandbox.inspect_in_sandbox(parsed_phish)
    assert res_pw.form_password_field_detected is True
    assert "SANDBOX_CREDENTIAL_FORM_DETECTED" in res_pw.indicators
    assert res_pw.page_title_redacted == "Verify Wallet"

    # 4. SSRF protection rejects private loopback target cleanly inside sandbox
    ssrf_target = parse_and_canonicalize_url("http://127.0.0.1/admin")
    ssrf_res = sandbox.inspect_in_sandbox(ssrf_target)
    assert ssrf_res.executed_in_sandbox is False
    assert any(ind.startswith("SSRF_BLOCKED") for ind in ssrf_res.indicators)

    # 5. End-to-end SmartURLInspector fuses threat intel + lexical indicators
    inspector = SmartURLInspector(threat_intel=intel, sandbox=sandbox)
    out = inspector.inspect("https://malware-drop.example/payload.apk")
    assert out.status == EventStatus.MALICIOUS
    assert "THREAT_INTEL_MALICIOUS:urlhaus" in out.indicators


@pytest.mark.security
def test_production_mode_enforces_tls_and_disables_dev_session_endpoint() -> None:
    prod_settings = BackendSettings(
        environment="production",
        database_url="sqlite:///:memory:",
        auth_signing_secret="production-grade-secret-at-least-32-chars",
        require_tls_in_production=True,
        allow_dev_session_token=True,  # even if misconfigured, production rejects /v1/auth/session
    )
    app = create_app(settings=prod_settings)
    client = AsgiClient(app)

    # Plain HTTP without X-Forwarded-Proto=https must be rejected in production
    plain_resp = client.get("/health")
    assert plain_resp.status_code == 403
    assert plain_resp.json()["error_code"] == "TLS_REQUIRED"

    # Dev token endpoint must remain strictly disabled even over https proxy header
    dev_tok_resp = client.post(
        "/v1/auth/session",
        json={"subject_id": "u", "device_id": "d"},
        headers={"X-Forwarded-Proto": "https"},
    )
    assert dev_tok_resp.status_code == 403
    assert dev_tok_resp.json()["detail"]["error_code"] == "DEV_AUTH_DISABLED"

    # HTTPS proxy header succeeds on /health
    tls_ok = client.get("/health", headers={"X-Forwarded-Proto": "https"})
    assert tls_ok.status_code == 200
    app.state.container.store.close()
