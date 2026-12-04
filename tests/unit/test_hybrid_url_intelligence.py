"""Comprehensive tests for the Hybrid URL Intelligence Architecture & Risk Decision Engine."""

from __future__ import annotations

import json
from pathlib import Path
import secrets

import httpx
import pytest

from ai_engine.contracts import OnlineInspectionStatus, UrlDecisionState
from ai_engine.fusion.schemas import EventStatus
from ai_engine.url import (
    BoundedHttpSandbox,
    CompositeThreatIntel,
    HttpHopResponse,
    HybridUrlRiskDecisionEngine,
    LocalThreatFeedAdapter,
    LocalUrlEvidence,
    OnlineUrlEvidence,
    RedirectResolutionConfig,
    SafeRedirectResolver,
    SmartURLInspector,
    UrlHausFeedAdapter,
    UrlInspectionCache,
)
from backend.app.core.config import BackendSettings
from backend.app.main import create_app
from tests.integration.asgi_helper import AsgiClient

_HYBRID_FIXTURES_PATH = (
    Path(__file__).resolve().parents[2]
    / "contracts"
    / "fixtures"
    / "url_hybrid_decision_fixtures.json"
)


def _load_hybrid_fixtures() -> list[dict]:
    return json.loads(_HYBRID_FIXTURES_PATH.read_text(encoding="utf-8"))["fusion_cases"]


class _StaticDnsResolver:
    def __init__(self, mapping: dict[str, list[str]]) -> None:
        self._mapping = mapping

    def resolve(self, hostname: str) -> list[str]:
        if hostname not in self._mapping:
            raise OSError(f"Unmapped host: {hostname}")
        return self._mapping[hostname]


class _MapHttpTransport:
    def __init__(self, mapping: dict[str, HttpHopResponse]) -> None:
        self._mapping = mapping

    def fetch_hop(
        self,
        *,
        url: str,
        pinned_ip: str,
        timeout_seconds: float,
        max_content_bytes: int,
    ) -> HttpHopResponse:
        del pinned_ip, timeout_seconds, max_content_bytes
        if url not in self._mapping:
            raise TimeoutError(f"Simulated network timeout for {url}")
        return self._mapping[url]


@pytest.mark.unit
@pytest.mark.parametrize("case", _load_hybrid_fixtures(), ids=lambda c: str(c["id"]))
def test_hybrid_decision_contract_fixtures(case: dict) -> None:
    local_raw = case["local"]
    online_raw = case["online"]

    local_ev = LocalUrlEvidence(
        decision=UrlDecisionState(local_raw["decision"]),
        risk_score=local_raw.get("risk_score"),
        confidence=local_raw.get("confidence"),
        indicators=tuple(local_raw.get("indicators", [])),
        ssrf_blocked=bool(local_raw.get("ssrf_blocked", False)),
        parse_rejected=bool(local_raw.get("parse_rejected", False)),
        unsupported_scheme=bool(local_raw.get("unsupported_scheme", False)),
        allowlist_verified=bool(local_raw.get("allowlist_verified", False)),
        is_shortener=bool(local_raw.get("is_shortener", False)),
        reason_code=str(local_raw.get("reason_code", "URL_INSUFFICIENT_EVIDENCE")),
    )
    online_ev = OnlineUrlEvidence(
        status=OnlineInspectionStatus(online_raw["status"]),
        decision=UrlDecisionState(online_raw["decision"])
        if online_raw.get("decision")
        else None,
        risk_score=online_raw.get("risk_score"),
        confidence=online_raw.get("confidence"),
        indicators=tuple(online_raw.get("indicators", [])),
        redirect_ssrf_blocked=bool(online_raw.get("redirect_ssrf_blocked", False)),
        redirect_loop_detected=bool(online_raw.get("redirect_loop_detected", False)),
        truncated_redirects=bool(online_raw.get("truncated_redirects", False)),
        redirect_fetch_error=bool(online_raw.get("redirect_fetch_error", False)),
        executable_mime_detected=bool(online_raw.get("executable_mime_detected", False)),
        sandbox_credential_form=bool(online_raw.get("sandbox_credential_form", False)),
        threat_intel_clean=bool(online_raw.get("threat_intel_clean", False)),
        threat_intel_malicious=bool(online_raw.get("threat_intel_malicious", False)),
        threat_intel_suspicious=bool(online_raw.get("threat_intel_suspicious", False)),
        threat_intel_has_failure=bool(online_raw.get("threat_intel_has_failure", False)),
    )

    out = HybridUrlRiskDecisionEngine.decide(
        local_ev, online_ev, canonical_url="https://fixture.example/path"
    )
    assert out.decision.value == case["expected_decision"]
    assert out.online_status.value == case["expected_online_status"]
    if out.decision == UrlDecisionState.UNKNOWN:
        assert out.decision != UrlDecisionState.SAFE
        assert out.event_status != EventStatus.BENIGN
        assert out.event_status != EventStatus.SAFE


@pytest.mark.unit
def test_inspector_enforces_unknown_not_safe_across_failures_loops_and_empty_intel() -> None:
    # 1. Empty threat-intel (no hit, no failure) -> INCONCLUSIVE & UNKNOWN (never SAFE)
    empty_remote = UrlHausFeedAdapter(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, text="# empty\n"))
    )
    ins_empty = SmartURLInspector(threat_intel=CompositeThreatIntel([empty_remote]))
    res_empty = ins_empty.inspect("https://brandnew-unseen-site.example/about")
    assert res_empty.decision == UrlDecisionState.UNKNOWN
    assert res_empty.online_status == OnlineInspectionStatus.INCONCLUSIVE
    assert res_empty.decision != UrlDecisionState.SAFE

    # 2. Threat-intel provider HTTP 503 failure -> UNAVAILABLE & UNKNOWN (never SAFE)
    down_remote = UrlHausFeedAdapter(
        transport=httpx.MockTransport(lambda req: httpx.Response(503, text="down"))
    )
    ins_down = SmartURLInspector(threat_intel=CompositeThreatIntel([down_remote]))
    res_down = ins_down.inspect("https://another-unverified.example/")
    assert res_down.decision == UrlDecisionState.UNKNOWN
    assert res_down.online_status == OnlineInspectionStatus.UNAVAILABLE
    assert res_down.provider_statuses[0]["status"] == "unavailable"

    # 3. Provider unavailable preserves local SUSPICIOUS brand typosquatting
    res_preserved = ins_down.inspect("https://paypa1.com/login")
    assert res_preserved.decision == UrlDecisionState.SUSPICIOUS
    assert res_preserved.status == EventStatus.SUSPICIOUS
    assert "BRAND_LOOKALIKE:paypal" in res_preserved.indicators

    # 4. Redirect loop -> SUSPICIOUS + REDIRECT_LOOP_DETECTED (never SAFE)
    from ai_engine.url.ssrf import SsrfGuard

    guard = SsrfGuard(dns_resolver=_StaticDnsResolver({"loop.example": ["93.184.216.34"]}))
    loop_transport = _MapHttpTransport(
        {
            "https://loop.example/": HttpHopResponse(
                status_code=302,
                headers={"location": "https://loop.example/a"},
                content_length_bytes=0,
            ),
            "https://loop.example/a": HttpHopResponse(
                status_code=302,
                headers={"location": "https://loop.example/"},
                content_length_bytes=0,
            ),
        }
    )
    resolver_loop = SafeRedirectResolver(
        ssrf_guard=guard,
        transport=loop_transport,
        config=RedirectResolutionConfig(max_redirects=5),
        allow_test_transport=True,
    )
    ins_loop = SmartURLInspector(ssrf_guard=guard, resolver=resolver_loop)
    res_loop = ins_loop.inspect("https://loop.example/", allow_sandbox_fetch=True)
    assert res_loop.decision == UrlDecisionState.SUSPICIOUS
    assert res_loop.redirect_loop_detected is True
    assert "REDIRECT_LOOP_DETECTED" in res_loop.indicators

    # 5. Timeout during online redirect expansion preserves UNKNOWN (never SAFE)
    timeout_resolver = SafeRedirectResolver(
        ssrf_guard=guard,
        transport=_MapHttpTransport({}),  # Raises TimeoutError
        allow_test_transport=True,
    )
    ins_timeout = SmartURLInspector(ssrf_guard=guard, resolver=timeout_resolver)
    res_timeout = ins_timeout.inspect("https://loop.example/", allow_sandbox_fetch=True)
    assert res_timeout.decision == UrlDecisionState.UNKNOWN
    assert res_timeout.online_status == OnlineInspectionStatus.UNAVAILABLE
    assert "REDIRECT_FETCH_INCOMPLETE" in res_timeout.indicators


@pytest.mark.integration
def test_backend_url_inspect_endpoint_cache_fusion_and_four_state_contract() -> None:
    intel = CompositeThreatIntel(
        [
            LocalThreatFeedAdapter(
                source_name="verified_local",
                benign_domains={"wikipedia.org"},
                malicious_domains={"malware.bad.example"},
            )
        ]
    )
    sandbox = BoundedHttpSandbox(
        transport=httpx.MockTransport(
            lambda req: httpx.Response(200, headers={"content-type": "text/html"}, text="<html><title>OK</title></html>")
        )
    )
    custom_inspector = SmartURLInspector(
        threat_intel=intel,
        sandbox=sandbox,
        cache=UrlInspectionCache(max_entries=32, ttl_seconds=60.0),
    )
    settings = BackendSettings(
        environment="development",
        auth_signing_secret=secrets.token_hex(32),
        allow_dev_session_token=True,
    )
    app = create_app(settings=settings)
    app.state.container.url_inspector = custom_inspector
    client = AsgiClient(app)

    tok = client.post(
        "/v1/auth/session",
        json={"subject_id": "sub-hybrid", "device_id": "dev-1"},
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {tok}"}

    # Unverified URL stays UNKNOWN (not SAFE) and populates cache
    r1 = client.post(
        "/v1/url/inspect",
        headers=headers,
        json={
            "url": "https://unseen-merchant.example/info?token=secretValue99",
            "allow_sandbox_fetch": False,
            "correlation_id": "corr-hybrid-1",
        },
    )
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["decision"] == "UNKNOWN"
    assert d1["cache_hit"] is False
    assert d1["auto_open_permitted"] is False

    # Repeat scan hits bounded TTL cache
    r2 = client.post(
        "/v1/url/inspect",
        headers=headers,
        json={
            "url": "https://unseen-merchant.example/info?token=secretValue99",
            "allow_sandbox_fetch": False,
        },
    )
    assert r2.status_code == 200
    assert r2.json()["cache_hit"] is True

    # Client strong local MALICIOUS evidence overrides allowlisted online target safely
    r3 = client.post(
        "/v1/url/inspect",
        headers=headers,
        json={
            "url": "https://wikipedia.org/",
            "allow_sandbox_fetch": False,
            "local_decision": "MALICIOUS",
            "local_risk_score": 0.94,
            "local_indicators": ["CUSTOM_LOCAL_THREAT"],
        },
    )
    assert r3.status_code == 200
    d3 = r3.json()
    assert d3["decision"] == "MALICIOUS"
    assert "CUSTOM_LOCAL_THREAT" in d3["indicators"]
