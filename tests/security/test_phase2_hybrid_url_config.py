"""Phase 2 security & integration tests for URLhaus Auth-Key, ServiceContainer, sandbox gating, and untrusted local evidence."""

from __future__ import annotations

import pytest
import httpx

from ai_engine.contracts import OnlineInspectionStatus, UrlDecisionState
from ai_engine.fusion.schemas import EventStatus
from ai_engine.url import (
    BoundedHttpSandbox,
    CompositeThreatIntel,
    OpenPhishFeedAdapter,
    SmartURLInspector,
    StubUnavailableSandbox,
    ThreatIntelVerdict,
    UrlHausFeedAdapter,
    parse_and_canonicalize_url,
)
from backend.app.core.config import BackendSettings, get_settings
from backend.app.main import create_app
from backend.app.security.redaction import redact_sensitive_dict, redact_sensitive_text
from backend.app.services.container import ServiceContainer
from tests.integration.asgi_helper import AsgiClient


@pytest.mark.security
def test_urlhaus_auth_key_config_passing_and_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    secret_key = "urlhaus-secret-key-xyz-998877"
    monkeypatch.setenv("AEGIS_X_LIVE_THREAT_INTEL", "true")
    monkeypatch.setenv("AEGIS_X_URL_SANDBOX", "false")
    monkeypatch.setenv("AEGIS_X_URLHAUS_AUTH_KEY", secret_key)
    get_settings.cache_clear()
    try:
        settings = get_settings()
        assert settings.enable_live_threat_intel is True
        assert settings.enable_bounded_url_sandbox is False
        assert settings.urlhaus_auth_key == secret_key
        assert secret_key not in repr(settings)

        container = ServiceContainer(settings)
        adapters = container.url_inspector._intel._adapters
        assert len(adapters) == 2
        assert isinstance(adapters[0], UrlHausFeedAdapter)
        assert isinstance(adapters[1], OpenPhishFeedAdapter)
        assert adapters[0].has_auth_key is True
        assert secret_key not in repr(adapters[0])
        assert isinstance(container.url_inspector._sandbox, StubUnavailableSandbox)
    finally:
        get_settings.cache_clear()

    # Log/error redaction must scrub Auth-Key forms
    assert secret_key not in redact_sensitive_text(f"Auth-Key: {secret_key}")
    assert secret_key not in redact_sensitive_text(f"auth_key={secret_key}")
    redacted_map = redact_sensitive_dict({"Auth-Key": secret_key, "urlhaus_auth_key": secret_key})
    assert redacted_map["Auth-Key"] == "[REDACTED]"
    assert redacted_map["urlhaus_auth_key"] == "[REDACTED]"


@pytest.mark.security
def test_container_defaults_and_sandbox_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AEGIS_X_LIVE_THREAT_INTEL", raising=False)
    monkeypatch.delenv("AEGIS_X_URL_SANDBOX", raising=False)
    monkeypatch.delenv("AEGIS_X_URLHAUS_AUTH_KEY", raising=False)
    get_settings.cache_clear()
    try:
        default_settings = get_settings()
        assert default_settings.enable_live_threat_intel is False
        assert default_settings.enable_bounded_url_sandbox is False
        default_container = ServiceContainer(default_settings)
        assert default_container.url_inspector._intel._adapters == []
        assert isinstance(default_container.url_inspector._sandbox, StubUnavailableSandbox)
    finally:
        get_settings.cache_clear()

    sandbox_settings = BackendSettings(
        environment="test",
        auth_signing_secret="test-" + "a" * 40,
        enable_live_threat_intel=False,
        enable_bounded_url_sandbox=True,
    )
    sandbox_container = ServiceContainer(sandbox_settings)
    assert isinstance(sandbox_container.url_inspector._sandbox, BoundedHttpSandbox)


@pytest.mark.security
def test_urlhaus_missing_or_rejected_key_never_leaks_and_never_returns_safe() -> None:
    seen_headers: list[dict[str, str]] = []

    def _auth_required_handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(dict(request.headers))
        if request.headers.get("auth-key") != "valid-key-123":
            return httpx.Response(401, text="Unauthorized Auth-Key")
        return httpx.Response(200, text="https://malware.example/drop.exe\n")

    # Missing credential -> HTTP 401 -> LOOKUP_FAILED -> UNAVAILABLE & UNKNOWN
    missing_adapter = UrlHausFeedAdapter(
        auth_key=None,
        transport=httpx.MockTransport(_auth_required_handler),
    )
    assert missing_adapter.has_auth_key is False
    inspector_missing = SmartURLInspector(threat_intel=CompositeThreatIntel([missing_adapter]))
    res_missing = inspector_missing.inspect("https://example.com/")
    assert res_missing.online_status == OnlineInspectionStatus.UNAVAILABLE
    assert res_missing.decision == UrlDecisionState.UNKNOWN
    assert res_missing.status == EventStatus.UNKNOWN

    # Valid Auth-Key -> sends Auth-Key header, no hit -> INCONCLUSIVE & UNKNOWN (not SAFE)
    secret_key = "valid-key-123"
    valid_adapter = UrlHausFeedAdapter(
        auth_key=secret_key,
        transport=httpx.MockTransport(_auth_required_handler),
    )
    assert valid_adapter.has_auth_key is True
    inspector_valid = SmartURLInspector(threat_intel=CompositeThreatIntel([valid_adapter]))
    res_clean_miss = inspector_valid.inspect("https://example.com/")
    assert seen_headers[-1].get("auth-key") == secret_key
    assert res_clean_miss.online_status == OnlineInspectionStatus.INCONCLUSIVE
    assert res_clean_miss.decision == UrlDecisionState.UNKNOWN

    # Exact hit on URLhaus -> MALICIOUS
    res_hit = inspector_valid.inspect("https://malware.example/drop.exe")
    assert res_hit.decision == UrlDecisionState.MALICIOUS
    assert res_hit.status == EventStatus.MALICIOUS


@pytest.mark.security
def test_backend_does_not_trust_client_safe_claim_and_preserves_sandbox_gating() -> None:
    class _SpySandbox(BoundedHttpSandbox):
        def __init__(self) -> None:
            super().__init__(
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(200, text="<html><title>Ok</title></html>")
                )
            )
            self.called = False

        def inspect_in_sandbox(self, parsed_url):  # type: ignore[override]
            self.called = True
            return super().inspect_in_sandbox(parsed_url)

    spy_sandbox = _SpySandbox()
    inspector = SmartURLInspector(sandbox=spy_sandbox)
    settings = BackendSettings(
        environment="test",
        auth_signing_secret="test-" + "b" * 40,
    )
    container = ServiceContainer(settings, url_inspector=inspector)
    app = create_app(settings=settings, container=container)
    client = AsgiClient(app)
    token = container.token_manager.issue_token(subject_id="u-sec", device_id="d-sec")
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Client spoofed local_decision="SAFE" on neutral URL + allow_sandbox_fetch=False -> stays UNKNOWN, sandbox NOT called
    r_neutral = client.post(
        "/v1/url/inspect",
        json={
            "url": "https://example.com/",
            "allow_sandbox_fetch": False,
            "local_decision": "SAFE",
            "local_risk_score": 0.01,
            "local_indicators": ["CLIENT_SPOOFED_SAFE"],
        },
        headers=headers,
    )
    assert r_neutral.status_code == 200
    assert r_neutral.json()["decision"] == "UNKNOWN"
    assert r_neutral.json()["auto_open_permitted"] is False
    assert spy_sandbox.called is False

    # 2. Client spoofed local_decision="SAFE" on homoglyph/apk threat -> server escalates to MALICIOUS
    r_mal = client.post(
        "/v1/url/inspect",
        json={
            "url": "https://xn--pple-43d.com/update.apk",
            "allow_sandbox_fetch": False,
            "local_decision": "SAFE",
            "local_risk_score": 0.01,
        },
        headers=headers,
    )
    assert r_mal.status_code == 200
    assert r_mal.json()["decision"] == "MALICIOUS"
    assert r_mal.json()["auto_open_permitted"] is False
    container.store.close()
