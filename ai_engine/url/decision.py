"""Deterministic Hybrid URL Risk Decision Engine & bounded TTL cache.

Unifies Local Instant Inspection + Online Deep Inspection strictly under the
four canonical decision states: SAFE, SUSPICIOUS, MALICIOUS, UNKNOWN.

Key safety invariants:
1. UNKNOWN is an independent state and never an alias for SAFE.
2. Absence of threat-intel reports, network timeouts, unavailable providers,
   unsupported schemes, or incomplete redirects never produce SAFE.
3. Strong local MALICIOUS or SUSPICIOUS evidence is never erased by empty or
   unavailable online results.
4. Confidence is kept separate from state and never promotes UNKNOWN -> SAFE.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import time

from ai_engine.contracts import OnlineInspectionStatus, UrlDecisionState
from ai_engine.fusion.schemas import EventStatus


@dataclass(frozen=True)
class LocalUrlEvidence:
    """Evidence and preliminary verdict produced by local instant inspection."""

    decision: UrlDecisionState
    risk_score: float | None
    confidence: float | None
    indicators: tuple[str, ...]
    ssrf_blocked: bool = False
    parse_rejected: bool = False
    unsupported_scheme: bool = False
    allowlist_verified: bool = False
    is_shortener: bool = False
    reason_code: str = "URL_INSUFFICIENT_EVIDENCE"
    timestamp_utc: datetime | None = None


@dataclass(frozen=True)
class OnlineUrlEvidence:
    """Evidence and verdict from bounded online redirect/threat-intel/sandbox inspection."""

    status: OnlineInspectionStatus
    decision: UrlDecisionState | None = None
    risk_score: float | None = None
    confidence: float | None = None
    indicators: tuple[str, ...] = ()
    redirect_ssrf_blocked: bool = False
    redirect_loop_detected: bool = False
    truncated_redirects: bool = False
    redirect_fetch_error: bool = False
    executable_mime_detected: bool = False
    sandbox_credential_form: bool = False
    sandbox_executable_artifact: bool = False
    sandbox_fetch_failed: bool = False
    threat_intel_clean: bool = False
    threat_intel_malicious: bool = False
    threat_intel_suspicious: bool = False
    threat_intel_has_failure: bool = False
    provider_statuses: tuple[dict[str, object], ...] = ()
    reason_code: str | None = None
    timestamp_utc: datetime | None = None


@dataclass(frozen=True)
class HybridUrlFusionOutcome:
    """Combined decision preserving provenance, uncertainty, and audit metadata."""

    decision: UrlDecisionState
    event_status: EventStatus
    risk_score: float | None
    confidence: float | None
    online_status: OnlineInspectionStatus
    local_decision: UrlDecisionState
    online_decision: UrlDecisionState | None
    reason_code: str
    explanation: str
    indicators: tuple[str, ...]
    timestamp_utc: datetime


def decision_to_event_status(
    decision: UrlDecisionState,
    *,
    blocked: bool = False,
) -> EventStatus:
    """Map the 4 canonical URL decisions cleanly to SecurityEvent.status."""
    if blocked:
        return EventStatus.BLOCKED
    if decision == UrlDecisionState.SAFE:
        return EventStatus.BENIGN
    if decision == UrlDecisionState.SUSPICIOUS:
        return EventStatus.SUSPICIOUS
    if decision == UrlDecisionState.MALICIOUS:
        return EventStatus.MALICIOUS
    return EventStatus.UNKNOWN


class HybridUrlRiskDecisionEngine:
    """Order-safe deterministic fusion over Local Instant and Online Deep URL evidence."""

    @staticmethod
    def decide(
        local: LocalUrlEvidence,
        online: OnlineUrlEvidence | None = None,
        *,
        canonical_url: str = "",
        now_utc: datetime | None = None,
    ) -> HybridUrlFusionOutcome:
        ts = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        eff_online = online or OnlineUrlEvidence(
            status=OnlineInspectionStatus.NOT_CHECKED
        )
        merged_indicators = tuple(
            dict.fromkeys([*local.indicators, *eff_online.indicators])
        )

        # 1. Hard blocks: SSRF, DNS rebinding redirects, parse/scheme rejections
        if local.ssrf_blocked or eff_online.redirect_ssrf_blocked:
            return HybridUrlFusionOutcome(
                decision=UrlDecisionState.MALICIOUS,
                event_status=EventStatus.BLOCKED,
                risk_score=1.0,
                confidence=1.0,
                online_status=eff_online.status,
                local_decision=local.decision,
                online_decision=eff_online.decision,
                reason_code="URL_SSRF_PRIVATE_TARGET",
                explanation=(
                    f"Blocked unsafe or internal SSRF target for '{canonical_url or '[invalid]'}'."
                ),
                indicators=merged_indicators,
                timestamp_utc=ts,
            )

        if local.parse_rejected:
            # Unsupported schemes (javascript:, file:) are malicious/blocked;
            # syntactically malformed inputs remain UNKNOWN (never SAFE) and blocked from open.
            dec = (
                UrlDecisionState.MALICIOUS
                if local.unsupported_scheme
                else UrlDecisionState.UNKNOWN
            )
            return HybridUrlFusionOutcome(
                decision=dec,
                event_status=EventStatus.BLOCKED,
                risk_score=1.0 if local.unsupported_scheme else None,
                confidence=1.0 if local.unsupported_scheme else None,
                online_status=eff_online.status,
                local_decision=local.decision,
                online_decision=eff_online.decision,
                reason_code=(
                    "URL_UNSUPPORTED_SCHEME"
                    if local.unsupported_scheme
                    else "URL_UNSAFE_OR_MALFORMED"
                ),
                explanation=(
                    "Rejected URL due to unsupported scheme or malformed syntax; cannot be treated as safe."
                ),
                indicators=merged_indicators,
                timestamp_utc=ts,
            )

        # 2. Strong MALICIOUS evidence from either local or online is preserved unconditionally
        online_malicious = (
            eff_online.decision == UrlDecisionState.MALICIOUS
            or eff_online.threat_intel_malicious
            or eff_online.executable_mime_detected
            or eff_online.sandbox_executable_artifact
            or eff_online.sandbox_credential_form
        )
        if local.decision == UrlDecisionState.MALICIOUS or online_malicious:
            best_score = max(
                local.risk_score or 0.0,
                eff_online.risk_score or 0.0,
                0.90,
            )
            best_conf = max(
                local.confidence or 0.0,
                eff_online.confidence or 0.0,
                best_score,
            )
            reason = (
                "URL_ONLINE_MALICIOUS_CONFIRMED"
                if online_malicious and local.decision != UrlDecisionState.MALICIOUS
                else local.reason_code
                if local.decision == UrlDecisionState.MALICIOUS
                and local.reason_code != "URL_INSUFFICIENT_EVIDENCE"
                else "URL_MALICIOUS_CONFIRMED"
            )
            return HybridUrlFusionOutcome(
                decision=UrlDecisionState.MALICIOUS,
                event_status=EventStatus.MALICIOUS,
                risk_score=round(min(1.0, best_score), 6),
                confidence=round(min(1.0, best_conf), 6),
                online_status=eff_online.status,
                local_decision=local.decision,
                online_decision=eff_online.decision,
                reason_code=reason,
                explanation=(
                    f"URL '{canonical_url}' classified MALICIOUS (risk={best_score:.2f}; "
                    f"local={local.decision.value}, online={eff_online.status.value})."
                ),
                indicators=merged_indicators,
                timestamp_utc=ts,
            )

        # 3. SUSPICIOUS evidence (local or online, including redirect loops/truncations)
        online_redirect_anomaly = (
            eff_online.redirect_loop_detected or eff_online.truncated_redirects
        )
        online_suspicious = (
            eff_online.decision == UrlDecisionState.SUSPICIOUS
            or eff_online.threat_intel_suspicious
            or online_redirect_anomaly
        )
        if local.decision == UrlDecisionState.SUSPICIOUS or online_suspicious:
            best_score = max(
                local.risk_score or 0.0,
                eff_online.risk_score or 0.0,
                0.55 if online_redirect_anomaly else 0.45,
            )
            best_conf = (
                max(local.confidence or 0.0, eff_online.confidence or 0.0)
                if (local.confidence is not None or eff_online.confidence is not None)
                else round(best_score, 6)
            )
            reason = (
                "URL_REDIRECT_LOOP_OR_TRUNCATED"
                if online_redirect_anomaly and local.decision != UrlDecisionState.SUSPICIOUS
                else "URL_SUSPICIOUS_PRESERVED"
                if local.decision == UrlDecisionState.SUSPICIOUS
                and eff_online.status
                in {
                    OnlineInspectionStatus.UNAVAILABLE,
                    OnlineInspectionStatus.INCONCLUSIVE,
                    OnlineInspectionStatus.NOT_CHECKED,
                }
                else local.reason_code
                if local.decision == UrlDecisionState.SUSPICIOUS
                and local.reason_code != "URL_INSUFFICIENT_EVIDENCE"
                else "URL_SUSPICIOUS_SIGNALS"
            )
            return HybridUrlFusionOutcome(
                decision=UrlDecisionState.SUSPICIOUS,
                event_status=EventStatus.SUSPICIOUS,
                risk_score=round(min(0.84, max(0.35, best_score)), 6),
                confidence=round(min(1.0, best_conf), 6),
                online_status=eff_online.status,
                local_decision=local.decision,
                online_decision=eff_online.decision,
                reason_code=reason,
                explanation=(
                    f"URL '{canonical_url}' classified SUSPICIOUS (risk={best_score:.2f}; "
                    f"local={local.decision.value}, online={eff_online.status.value})."
                ),
                indicators=merged_indicators,
                timestamp_utc=ts,
            )

        # 4. Incomplete/failed network or threat-intel checks NEVER yield SAFE when unverified
        has_incomplete_online = (
            eff_online.redirect_fetch_error
            or eff_online.sandbox_fetch_failed
            or eff_online.threat_intel_has_failure
            or eff_online.status
            in {
                OnlineInspectionStatus.UNAVAILABLE,
                OnlineInspectionStatus.INCONCLUSIVE,
            }
        )

        # Preserve pre-verified local SAFE on online timeout/unavailability unless contradicted,
        # while clearly marking deep inspection unavailable/incomplete.
        if local.decision == UrlDecisionState.SAFE and local.allowlist_verified:
            preserved_score = (
                min(0.20, local.risk_score)
                if local.risk_score is not None
                else 0.08
            )
            reason = (
                "URL_ONLINE_UNAVAILABLE_LOCAL_SAFE"
                if eff_online.status
                in {
                    OnlineInspectionStatus.UNAVAILABLE,
                    OnlineInspectionStatus.INCONCLUSIVE,
                }
                else "URL_ALLOWLIST_VERIFIED"
            )
            return HybridUrlFusionOutcome(
                decision=UrlDecisionState.SAFE,
                event_status=EventStatus.BENIGN,
                risk_score=round(preserved_score, 6),
                confidence=local.confidence if local.confidence is not None else 0.85,
                online_status=eff_online.status,
                local_decision=local.decision,
                online_decision=eff_online.decision,
                reason_code=reason,
                explanation=(
                    f"URL '{canonical_url}' matched verified allowlist policy "
                    f"(online={eff_online.status.value})."
                ),
                indicators=merged_indicators,
                timestamp_utc=ts,
            )

        # Online positive allowlist evidence can verify UNKNOWN -> SAFE ONLY when
        # no warnings, no fetch/provider failures, and no redirect anomalies exist.
        online_verified_safe = (
            eff_online.status == OnlineInspectionStatus.CHECKED
            and eff_online.decision == UrlDecisionState.SAFE
            and eff_online.threat_intel_clean
            and not has_incomplete_online
            and not local.is_shortener
        )
        if online_verified_safe:
            score = min(
                0.20,
                eff_online.risk_score
                if eff_online.risk_score is not None
                else (local.risk_score if local.risk_score is not None else 0.08),
            )
            return HybridUrlFusionOutcome(
                decision=UrlDecisionState.SAFE,
                event_status=EventStatus.BENIGN,
                risk_score=round(score, 6),
                confidence=eff_online.confidence if eff_online.confidence is not None else 0.85,
                online_status=OnlineInspectionStatus.CHECKED,
                local_decision=local.decision,
                online_decision=UrlDecisionState.SAFE,
                reason_code="URL_HYBRID_ALLOWLIST_SAFE",
                explanation=(
                    f"URL '{canonical_url}' verified SAFE by threat intelligence and redirect checks."
                ),
                indicators=merged_indicators,
                timestamp_utc=ts,
            )

        # 5. Default fallback: UNKNOWN (explicitly independent from SAFE; confidence never promotes UNKNOWN -> SAFE)
        bounded_score = local.risk_score
        if bounded_score is not None:
            bounded_score = round(min(0.34, max(0.0, bounded_score)), 6)

        if eff_online.status == OnlineInspectionStatus.UNAVAILABLE:
            reason_code = "URL_ONLINE_UNAVAILABLE_UNKNOWN"
        elif eff_online.status == OnlineInspectionStatus.INCONCLUSIVE:
            reason_code = "URL_ONLINE_INCONCLUSIVE_UNKNOWN"
        else:
            reason_code = "URL_INSUFFICIENT_EVIDENCE_UNKNOWN"

        return HybridUrlFusionOutcome(
            decision=UrlDecisionState.UNKNOWN,
            event_status=EventStatus.UNKNOWN,
            risk_score=bounded_score,
            confidence=local.confidence,
            online_status=eff_online.status,
            local_decision=local.decision,
            online_decision=eff_online.decision,
            reason_code=reason_code,
            explanation=(
                f"URL '{canonical_url}' could not be verified ({reason_code}); "
                "UNKNOWN is not safe by default."
            ),
            indicators=merged_indicators,
            timestamp_utc=ts,
        )


@dataclass
class _CacheRecord:
    expires_monotonic: float
    value: object


class UrlInspectionCache:
    """Bounded LRU + TTL cache keyed strictly by SHA-256 of canonical URL + mode."""

    def __init__(self, *, max_entries: int = 512, ttl_seconds: float = 300.0) -> None:
        self._max_entries = max(1, max_entries)
        self._ttl_seconds = max(1.0, ttl_seconds)
        self._entries: OrderedDict[str, _CacheRecord] = OrderedDict()

    @staticmethod
    def make_key(canonical_url: str, *, allow_sandbox_fetch: bool) -> str:
        digest = hashlib.sha256(canonical_url.encode("utf-8")).hexdigest()
        return f"{'deep' if allow_sandbox_fetch else 'local'}:{digest}"

    def get(self, key: str) -> object | None:
        rec = self._entries.get(key)
        if rec is None:
            return None
        if time.monotonic() >= rec.expires_monotonic:
            self._entries.pop(key, None)
            return None
        self._entries.move_to_end(key)
        return rec.value

    def put(self, key: str, value: object) -> None:
        self._entries[key] = _CacheRecord(
            expires_monotonic=time.monotonic() + self._ttl_seconds,
            value=value,
        )
        self._entries.move_to_end(key)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)
