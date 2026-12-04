"""Security tests for SSRF protection, redirect chains, threat intel, and SmartURLInspector (AX-603..AX-608)."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from ai_engine.contracts import UrlInspector
from ai_engine.fusion.schemas import EventStatus, EventType
from ai_engine.url import (
    CompositeThreatIntel,
    HttpHopResponse,
    LocalThreatFeedAdapter,
    RedirectResolutionConfig,
    SafeRedirectResolver,
    SmartURLInspector,
    SsrfGuard,
    ThreatIntelVerdict,
)


class _StubDnsResolver:
    def __init__(self, mapping: dict[str, list[str]]) -> None:
        self._mapping = mapping

    def resolve(self, hostname: str) -> list[str]:
        if hostname not in self._mapping:
            raise OSError(f"Unmapped host: {hostname}")
        return self._mapping[hostname]


class _StubHttpTransport:
    def __init__(self, responses: dict[str, HttpHopResponse]) -> None:
        self._responses = responses
        self.requested_urls: list[str] = []

    def fetch_hop(
        self,
        *,
        url: str,
        pinned_ip: str,
        timeout_seconds: float,
        max_content_bytes: int,
    ) -> HttpHopResponse:
        del pinned_ip, timeout_seconds, max_content_bytes
        self.requested_urls.append(url)
        return self._responses[url]


@pytest.mark.security
@pytest.mark.parametrize(
    "ssrf_url",
    [
        "http://127.0.0.1/admin",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://10.0.0.5/internal",
        "http://172.16.0.10/",
        "http://192.168.1.1/",
        "http://100.64.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://localhost:8080/health",
        "http://internal-svc.local/",
        "http://2130706433/",
        "http://0x7f.0.0.1/",
        "http://[fd00:ec2::254]/",
    ],
)
def test_ssrf_guard_blocks_all_internal_loopback_and_metadata_targets(ssrf_url: str) -> None:
    inspector = SmartURLInspector()
    result = inspector.inspect(ssrf_url, allow_sandbox_fetch=False)
    assert result.status == EventStatus.BLOCKED
    assert result.risk_score == pytest.approx(1.0)


@pytest.mark.security
def test_dns_rebinding_and_ssrf_redirect_targets_never_fetched() -> None:
    dns = _StubDnsResolver(
        {
            "rebind.example": ["93.184.216.34", "127.0.0.1"],
            "bit.ly": ["67.199.248.10"],
            "evil-redirect.example": ["93.184.216.35"],
        }
    )
    transport = _StubHttpTransport(
        {
            "https://bit.ly/safe": HttpHopResponse(
                status_code=302,
                headers={"location": "https://evil-redirect.example/login"},
                content_length_bytes=0,
            ),
            "https://evil-redirect.example/login": HttpHopResponse(
                status_code=302,
                headers={"location": "http://169.254.169.254/latest/meta-data/"},
                content_length_bytes=0,
            ),
        }
    )
    ssrf = SsrfGuard(dns_resolver=dns)
    resolver = SafeRedirectResolver(
        ssrf_guard=ssrf,
        transport=transport,
        config=RedirectResolutionConfig(max_redirects=5),
        allow_test_transport=True,
    )
    inspector = SmartURLInspector(ssrf_guard=ssrf, resolver=resolver)
    assert isinstance(inspector, UrlInspector)

    # 1. Mixed DNS (public + loopback) blocked before ANY HTTP request
    res_rebind = inspector.inspect("https://rebind.example/step", allow_sandbox_fetch=True)
    assert res_rebind.status == EventStatus.BLOCKED
    assert "https://rebind.example/step" not in transport.requested_urls

    # 2. Redirect chain captured up to internal redirect, which is then blocked
    res_redir = inspector.inspect("https://bit.ly/safe", allow_sandbox_fetch=True)
    assert res_redir.status == EventStatus.BLOCKED
    assert "http://169.254.169.254/latest/meta-data/" in res_redir.redirect_chain
    assert "http://169.254.169.254/latest/meta-data/" not in transport.requested_urls


@pytest.mark.security
def test_shortlink_expansion_apk_mime_blocking_and_threat_intel_provenance() -> None:
    dns = _StubDnsResolver(
        {
            "bit.ly": ["67.199.248.10"],
            "cdn.bad-example.org": ["93.184.216.40"],
        }
    )
    transport = _StubHttpTransport(
        {
            "https://bit.ly/app": HttpHopResponse(
                status_code=301,
                headers={"location": "https://cdn.bad-example.org/payload"},
                content_length_bytes=0,
            ),
            "https://cdn.bad-example.org/payload": HttpHopResponse(
                status_code=200,
                headers={"content-type": "application/vnd.android.package-archive"},
                content_length_bytes=4096,
            ),
        }
    )

    class _FailingAdapter:
        @property
        def source_name(self) -> str:
            return "failing_feed"

        def lookup(self, parsed_url: object, *, now_utc: object = None) -> object:
            raise ConnectionError("Feed timeout")

    feed = LocalThreatFeedAdapter(
        source_name="urlhaus_snapshot",
        malicious_domains={"bad-example.org"},
        feed_timestamp_utc=datetime(2026, 11, 26, 9, 0, 0, tzinfo=timezone.utc),
    )
    intel = CompositeThreatIntel([feed, _FailingAdapter()])  # type: ignore[list-item]

    ssrf = SsrfGuard(dns_resolver=dns)
    resolver = SafeRedirectResolver(
        ssrf_guard=ssrf, transport=transport, allow_test_transport=True
    )
    inspector = SmartURLInspector(ssrf_guard=ssrf, resolver=resolver, threat_intel=intel)

    res = inspector.inspect("https://bit.ly/app", allow_sandbox_fetch=True)
    assert res.status == EventStatus.MALICIOUS
    assert "EXECUTABLE_MIME_PAYLOAD" in res.indicators
    assert "THREAT_INTEL_MALICIOUS:urlhaus_snapshot" in res.indicators
    assert len(res.redirect_chain) == 2

    ev = inspector.to_security_event(res, correlation_id="corr-url")
    assert ev.event_type == EventType.URL_INSPECTION
    assert "bad-example.org" not in ev.evidence_reference

    # Verify failing threat intel adapter records explicit LOOKUP_FAILED entry
    from ai_engine.url import parse_and_canonicalize_url

    entries = intel.query_all(parse_and_canonicalize_url("https://cdn.bad-example.org/payload"))
    assert entries[0].verdict == ThreatIntelVerdict.MALICIOUS
    assert entries[1].verdict == ThreatIntelVerdict.LOOKUP_FAILED
