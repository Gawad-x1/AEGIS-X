"""SEC-02 tests ensuring UNKNOWN is strictly isolated from SAFE across decisions, API, and cache."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import secrets

import httpx
from pydantic import ValidationError
import pytest

from ai_engine.contracts import (
    OnlineInspectionStatus,
    UrlDecisionState,
    UrlInspectionResult,
)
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
    ThreatIntelEntry,
    ThreatIntelVerdict,
    UrlHausFeedAdapter,
    UrlInspectionCache,
)
from ai_engine.url.ssrf import SsrfGuard
from backend.app.api.v1.router import UrlInspectResponse
from backend.app.core.config import BackendSettings
from backend.app.main import create_app
from tests.integration.asgi_helper import AsgiClient


class _StaticCleanRemoteAdapter:
    """Stub remote threat-intel adapter (distinct from LocalThreatFeedAdapter)."""

    def __init__(self, verdict: ThreatIntelVerdict, *, source: str = "remote_allowlist") -> None:
        self._verdict = verdict
        self._source = source

    @property
    def source_name(self) -> str:
        return self._source

    def lookup(self, parsed_url: object, *, now_utc: datetime | None = None) -> ThreatIntelEntry:
        ts = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        return ThreatIntelEntry(
            source_name=self._source,
            queried_at_utc=ts,
            verdict=self._verdict,
            confidence=0.92 if self._verdict != ThreatIntelVerdict.UNKNOWN else None,
            reference_id=f"{self._source}:{self._verdict.value}"
            if self._verdict != ThreatIntelVerdict.UNKNOWN
            else None,
            feed_timestamp_utc=ts,
        )


class _FailingDnsResolver:
    def resolve(self, hostname: str) -> list[str]:
        raise TimeoutError(f"Timed out resolving {hostname}")


class _StaticDns:
    def resolve(self, hostname: str) -> list[str]:
        return ["93.184.216.34"]


class _TimeoutTransport:
    def fetch_hop(
        self,
        *,
        url: str,
        pinned_ip: str,
        timeout_seconds: float,
        max_content_bytes: int,
    ) -> HttpHopResponse:
        raise TimeoutError(f"Simulated network timeout fetching {url}")


@pytest.mark.unit
def test_sec02_response_validation_rejects_missing_null_unknown_and_contradictory_online_status() -> None:
    now = datetime.now(timezone.utc).isoformat()
    base = {
        "canonical_url": "https://unverified.example/login",
        "status": "BENIGN",
        "decision": "SAFE",
        "risk_score": 0.05,
        "confidence": 0.95,
        "reason_code": "URL_HYBRID_ALLOWLIST_SAFE",
        "inspection_source": "hybrid_backend",
        "inspected_at_utc": now,
        "indicators": ["THREAT_INTEL_ALLOWLIST:remote"],
        "redirect_chain": ["https://unverified.example/login"],
        "provider_statuses": [{"provider": "remote", "status": "checked", "verdict": "CLEAN"}],
        "explanation": "test",
        "auto_open_permitted": False,
        "recommended_ui_action": "NONE",
    }

    # 1. Missing online_status -> Pydantic validation fails closed
    missing_payload = dict(base)
    with pytest.raises(ValidationError):
        UrlInspectResponse(**missing_payload)

    # 2. online_status = None -> ValidationError
    null_payload = {**base, "online_status": None}
    with pytest.raises(ValidationError):
        UrlInspectResponse(**null_payload)

    # 3. Unknown/unrecognized online_status -> ValidationError
    unrecognized_payload = {**base, "online_status": "verified_maybe"}
    with pytest.raises(ValidationError):
        UrlInspectResponse(**unrecognized_payload)

    # 4. Contradictory SAFE with unavailable / inconclusive -> auto-downgraded to UNKNOWN
    for bad_status in ("unavailable", "inconclusive"):
        contradictory = UrlInspectResponse(**{**base, "online_status": bad_status})
        assert contradictory.decision == "UNKNOWN"
        assert contradictory.status == "UNKNOWN"
        assert contradictory.confidence is None
        assert contradictory.auto_open_permitted is False

    # 5. Contradictory status=MALICIOUS + decision=SAFE -> preserved MALICIOUS
    contra_mal = UrlInspectResponse(
        **{**base, "online_status": "checked", "status": "MALICIOUS", "decision": "SAFE"}
    )
    assert contra_mal.decision == "MALICIOUS"
    assert contra_mal.auto_open_permitted is False


@pytest.mark.unit
def test_sec02_empty_indicators_without_vs_with_explicit_verification() -> None:
    local_unknown = LocalUrlEvidence(
        decision=UrlDecisionState.UNKNOWN,
        risk_score=0.05,
        confidence=None,
        indicators=(),
        allowlist_verified=False,
    )

    # Empty indicators + online claim SAFE WITHOUT positive threat_intel_clean -> UNKNOWN
    unverified_out = HybridUrlRiskDecisionEngine.decide(
        local_unknown,
        OnlineUrlEvidence(
            status=OnlineInspectionStatus.CHECKED,
            decision=UrlDecisionState.SAFE,
            risk_score=0.04,
            indicators=(),
            threat_intel_clean=False,
        ),
        canonical_url="https://empty-no-proof.example/",
    )
    assert unverified_out.decision == UrlDecisionState.UNKNOWN
    assert unverified_out.event_status == EventStatus.UNKNOWN

    # Empty indicators + explicitly CLEAN verified remote provider -> SAFE
    verified_out = HybridUrlRiskDecisionEngine.decide(
        local_unknown,
        OnlineUrlEvidence(
            status=OnlineInspectionStatus.CHECKED,
            decision=UrlDecisionState.SAFE,
            risk_score=0.04,
            confidence=0.92,
            indicators=(),
            threat_intel_clean=True,
            provider_statuses=(
                {"provider": "verified_remote", "status": "checked", "verdict": "CLEAN"},
            ),
        ),
        canonical_url="https://verified-empty-warnings.example/",
    )
    assert verified_out.decision == UrlDecisionState.SAFE
    assert verified_out.event_status == EventStatus.BENIGN


@pytest.mark.unit
def test_sec02_timeout_failure_provider_unavailable_and_partial_scan_stay_unknown() -> None:
    guard = SsrfGuard(dns_resolver=_StaticDns())

    # 1. Network timeout during redirect expansion -> UNKNOWN & unavailable
    timeout_resolver = SafeRedirectResolver(ssrf_guard=guard, transport=_TimeoutTransport(), allow_test_transport=True)
    ins_timeout = SmartURLInspector(ssrf_guard=guard, resolver=timeout_resolver)
    r_timeout = ins_timeout.inspect("https://timeout-test.example/path", allow_sandbox_fetch=True)
    assert r_timeout.decision == UrlDecisionState.UNKNOWN
    assert r_timeout.status == EventStatus.UNKNOWN
    assert r_timeout.online_status == OnlineInspectionStatus.UNAVAILABLE

    # 2. Threat-intel provider network failure (HTTP 503) -> UNKNOWN & unavailable
    failing_remote = UrlHausFeedAdapter(
        transport=httpx.MockTransport(lambda req: httpx.Response(503, text="unavailable"))
    )
    ins_fail = SmartURLInspector(threat_intel=CompositeThreatIntel([failing_remote]))
    r_fail = ins_fail.inspect("https://provider-down.example/")
    assert r_fail.decision == UrlDecisionState.UNKNOWN
    assert r_fail.online_status == OnlineInspectionStatus.UNAVAILABLE

    # 3. Partial/incomplete online scan: 1 remote provider CLEAN, 1 provider failed -> UNKNOWN
    partial_intel = CompositeThreatIntel(
        [
            _StaticCleanRemoteAdapter(ThreatIntelVerdict.CLEAN, source="allowlist_a"),
            failing_remote,
        ]
    )
    ins_partial = SmartURLInspector(threat_intel=partial_intel)
    r_partial = ins_partial.inspect("https://partial-provider.example/")
    assert r_partial.decision == UrlDecisionState.UNKNOWN
    assert r_partial.online_status == OnlineInspectionStatus.UNAVAILABLE

    # 4. Sandbox fetch failure despite CLEAN remote provider -> UNKNOWN
    sandbox_fail = BoundedHttpSandbox(
        ssrf_guard=guard,
        transport=httpx.MockTransport(lambda req: (_ for _ in ()).throw(RuntimeError("sandbox reset"))),
    )
    ins_sb_fail = SmartURLInspector(
        ssrf_guard=guard,
        resolver=SafeRedirectResolver(
            ssrf_guard=guard,
            transport=type(
                "_OkTransport",
                (),
                {
                    "fetch_hop": staticmethod(
                        lambda **kw: HttpHopResponse(
                            status_code=200,
                            headers={"content-type": "text/html"},
                            content_length_bytes=128,
                        )
                    )
                },
            )(),
            allow_test_transport=True,
        ),
        threat_intel=CompositeThreatIntel(
            [_StaticCleanRemoteAdapter(ThreatIntelVerdict.CLEAN)]
        ),
        sandbox=sandbox_fail,
    )
    r_sb_fail = ins_sb_fail.inspect("https://sandbox-failed.example/", allow_sandbox_fetch=True)
    assert r_sb_fail.decision == UrlDecisionState.UNKNOWN
    assert r_sb_fail.online_status == OnlineInspectionStatus.UNAVAILABLE


@pytest.mark.unit
def test_sec02_local_safe_preserved_offline_but_does_not_overwrite_inconclusive_online() -> None:
    # Offline local allowlist -> SAFE with online_status=NOT_CHECKED (never falsely marked CHECKED!)
    offline_allowlist = SmartURLInspector(
        threat_intel=CompositeThreatIntel(
            [
                LocalThreatFeedAdapter(
                    source_name="trusted_offline_allowlist",
                    benign_domains={"wikipedia.org"},
                )
            ]
        )
    )
    r_offline = offline_allowlist.inspect("https://en.wikipedia.org/wiki/Security", allow_sandbox_fetch=False)
    assert r_offline.decision == UrlDecisionState.SAFE
    assert r_offline.status == EventStatus.BENIGN
    assert r_offline.online_status == OnlineInspectionStatus.NOT_CHECKED

    # Local SAFE + online remote empty/inconclusive -> UNKNOWN (local SAFE must NOT overwrite inconclusive online!)
    hybrid_inconclusive = SmartURLInspector(
        threat_intel=CompositeThreatIntel(
            [
                LocalThreatFeedAdapter(
                    source_name="trusted_offline_allowlist",
                    benign_domains={"wikipedia.org"},
                ),
                _StaticCleanRemoteAdapter(ThreatIntelVerdict.UNKNOWN, source="remote_feed"),
            ]
        )
    )
    r_hybrid = hybrid_inconclusive.inspect("https://en.wikipedia.org/wiki/Security", allow_sandbox_fetch=False)
    assert r_hybrid.decision == UrlDecisionState.UNKNOWN
    assert r_hybrid.status == EventStatus.UNKNOWN
    assert r_hybrid.online_status == OnlineInspectionStatus.INCONCLUSIVE

    # Direct fusion check: localDecision=SAFE preserved separately while fused decision=UNKNOWN
    fused = HybridUrlRiskDecisionEngine.decide(
        LocalUrlEvidence(
            decision=UrlDecisionState.SAFE,
            risk_score=0.05,
            confidence=0.90,
            indicators=("THREAT_INTEL_ALLOWLIST:local",),
            allowlist_verified=True,
        ),
        OnlineUrlEvidence(
            status=OnlineInspectionStatus.INCONCLUSIVE,
            decision=UrlDecisionState.UNKNOWN,
        ),
        canonical_url="https://en.wikipedia.org/wiki/Security",
    )
    assert fused.local_decision == UrlDecisionState.SAFE
    assert fused.online_decision == UrlDecisionState.UNKNOWN
    assert fused.online_status == OnlineInspectionStatus.INCONCLUSIVE
    assert fused.decision == UrlDecisionState.UNKNOWN
    assert fused.event_status == EventStatus.UNKNOWN


@pytest.mark.unit
def test_sec02_cache_preserves_unknown_and_downgrades_stale_or_incomplete_safe() -> None:
    cache = UrlInspectionCache(max_entries=16, ttl_seconds=60.0)
    inspector = SmartURLInspector(cache=cache)

    # 1. Cached UNKNOWN remains UNKNOWN (never becomes SAFE on cache hit)
    first = inspector.inspect("https://unseen-cache-domain.example/auth")
    assert first.decision == UrlDecisionState.UNKNOWN
    assert first.cache_hit is False

    second = inspector.inspect("https://unseen-cache-domain.example/auth")
    assert second.cache_hit is True
    assert second.decision == UrlDecisionState.UNKNOWN
    assert second.status == EventStatus.UNKNOWN
    assert second.online_status == OnlineInspectionStatus.NOT_CHECKED

    serialized = UrlInspectionCache.serialize_result(first)
    assert serialized["decision"] == "UNKNOWN"
    assert serialized["online_status"] == "not_checked"

    # 2. Cached result missing verification metadata downgrades SAFE -> UNKNOWN
    incomplete_payload: dict[str, object] = {
        "canonical_url": "https://missing-meta.example/",
        "status": "BENIGN",
        "decision": "SAFE",
        "online_status": "checked",
        "indicators": [],
        "provider_statuses": [],
    }
    deser_incomplete = UrlInspectionCache.deserialize_result(
        incomplete_payload, max_age_seconds=60.0
    )
    assert deser_incomplete.decision == UrlDecisionState.UNKNOWN
    assert deser_incomplete.status == EventStatus.UNKNOWN

    # 3. Stale cached SAFE entry (> ttl_seconds) downgrades to UNKNOWN
    old_ts = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    stale_safe_payload: dict[str, object] = {
        "canonical_url": "https://stale-safe.example/",
        "status": "BENIGN",
        "decision": "SAFE",
        "online_status": "checked",
        "timestamp_utc": old_ts,
        "indicators": ["THREAT_INTEL_ALLOWLIST:remote"],
        "provider_statuses": [{"provider": "remote", "status": "checked", "verdict": "CLEAN"}],
    }
    deser_stale = UrlInspectionCache.deserialize_result(
        stale_safe_payload, max_age_seconds=300.0
    )
    assert deser_stale.decision == UrlDecisionState.UNKNOWN
    assert deser_stale.status == EventStatus.UNKNOWN
    assert deser_stale.online_status == OnlineInspectionStatus.UNAVAILABLE
    assert "CACHE_ENTRY_STALE_OR_INCOMPLETE" in deser_stale.indicators

    # 4. SmartURLInspector reading an outdated SAFE object from cache refuses to serve stale SAFE
    stale_obj = UrlInspectionResult(
        canonical_url="https://stale-inmem.example/",
        status=EventStatus.BENIGN,
        risk_score=0.05,
        indicators=("THREAT_INTEL_ALLOWLIST:remote",),
        redirect_chain=("https://stale-inmem.example/",),
        explanation="old",
        decision=UrlDecisionState.SAFE,
        confidence=0.95,
        reason_code="URL_HYBRID_ALLOWLIST_SAFE",
        online_status=OnlineInspectionStatus.CHECKED,
        inspection_source="hybrid_backend",
        timestamp_utc=datetime.now(timezone.utc) - timedelta(hours=1),
        provider_statuses=({"provider": "remote", "status": "checked", "verdict": "CLEAN"},),
    )
    stale_key = UrlInspectionCache.make_key("https://stale-inmem.example/", allow_sandbox_fetch=False)
    cache.put(stale_key, stale_obj)
    res_stale = inspector.inspect("https://stale-inmem.example/", allow_sandbox_fetch=False)
    assert res_stale.decision == UrlDecisionState.UNKNOWN
    assert res_stale.status == EventStatus.UNKNOWN
