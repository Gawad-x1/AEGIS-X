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
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import time

from ai_engine.contracts import (
    OnlineInspectionStatus,
    UrlDecisionState,
    UrlInspectionResult,
)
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


_FAILURE_OR_INCOMPLETE_INDICATORS: frozenset[str] = frozenset(
    {
        "REDIRECT_FETCH_INCOMPLETE",
        "REDIRECT_RESOLUTION_INCOMPLETE",
        "SANDBOX_FETCH_FAILED",
        "ONLINE_INSPECTION_UNAVAILABLE",
        "CACHE_ENTRY_STALE_OR_INCOMPLETE",
    }
)


def _has_provider_failure(provider_statuses: tuple[dict[str, object], ...]) -> bool:
    for entry in provider_statuses:
        status_val = str(entry.get("status", "")).strip().lower()
        verdict_val = str(entry.get("verdict", "")).strip().upper()
        if status_val == "unavailable" or verdict_val == "LOOKUP_FAILED":
            return True
    return False


def _has_clean_provider(provider_statuses: tuple[dict[str, object], ...]) -> bool:
    return any(
        str(entry.get("status", "")).strip().lower() == "checked"
        and str(entry.get("verdict", "")).strip().upper() == "CLEAN"
        for entry in provider_statuses
    )


def _has_allowlist_indicator(indicators: tuple[str, ...]) -> bool:
    return any(
        ind == "THREAT_INTEL_ALLOWLIST" or ind.startswith("THREAT_INTEL_ALLOWLIST:")
        for ind in indicators
    )


def _has_adverse_provider_verdict(
    provider_statuses: tuple[dict[str, object], ...], verdict: str
) -> bool:
    target = verdict.strip().upper()
    return any(
        str(entry.get("verdict", "")).strip().upper() == target
        for entry in provider_statuses
    )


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
            or _has_adverse_provider_verdict(eff_online.provider_statuses, "MALICIOUS")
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
            or _has_adverse_provider_verdict(eff_online.provider_statuses, "SUSPICIOUS")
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
        provider_failed = _has_provider_failure(eff_online.provider_statuses)
        indicator_incomplete = any(
            ind in _FAILURE_OR_INCOMPLETE_INDICATORS for ind in eff_online.indicators
        )
        has_incomplete_online = (
            eff_online.redirect_fetch_error
            or eff_online.sandbox_fetch_failed
            or eff_online.threat_intel_has_failure
            or provider_failed
            or indicator_incomplete
            or eff_online.status
            in {
                OnlineInspectionStatus.UNAVAILABLE,
                OnlineInspectionStatus.INCONCLUSIVE,
            }
        )

        # Preserve legitimate offline local allowlist SAFE only when online deep
        # inspection did not run (NOT_CHECKED). Do NOT let a local SAFE result
        # silently overwrite an inconclusive, unavailable, or unverified online check.
        if (
            local.decision == UrlDecisionState.SAFE
            and local.allowlist_verified
            and eff_online.status == OnlineInspectionStatus.NOT_CHECKED
            and not has_incomplete_online
        ):
            preserved_score = (
                min(0.20, local.risk_score)
                if local.risk_score is not None
                else 0.08
            )
            return HybridUrlFusionOutcome(
                decision=UrlDecisionState.SAFE,
                event_status=EventStatus.BENIGN,
                risk_score=round(preserved_score, 6),
                confidence=local.confidence if local.confidence is not None else 0.85,
                online_status=OnlineInspectionStatus.NOT_CHECKED,
                local_decision=local.decision,
                online_decision=eff_online.decision,
                reason_code="URL_ALLOWLIST_VERIFIED",
                explanation=(
                    f"URL '{canonical_url}' matched verified offline local allowlist policy "
                    "(online=not_checked)."
                ),
                indicators=merged_indicators,
                timestamp_utc=ts,
            )

        # Normalize contradictory SAFE online decision if status != CHECKED or incomplete.
        normalized_online_decision = eff_online.decision
        if (
            eff_online.decision == UrlDecisionState.SAFE
            and (
                eff_online.status != OnlineInspectionStatus.CHECKED
                or has_incomplete_online
                or not eff_online.threat_intel_clean
            )
        ):
            normalized_online_decision = UrlDecisionState.UNKNOWN

        # Online positive allowlist evidence can verify SAFE ONLY when online
        # status is CHECKED, threat_intel_clean is backed by explicit positive
        # evidence when providers/indicators are present, and no failures occurred.
        provider_check_ok = (
            not eff_online.provider_statuses
            or _has_clean_provider(eff_online.provider_statuses)
        )
        online_verified_safe = (
            eff_online.status == OnlineInspectionStatus.CHECKED
            and normalized_online_decision == UrlDecisionState.SAFE
            and eff_online.threat_intel_clean
            and provider_check_ok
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
            online_decision=normalized_online_decision,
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

    @property
    def ttl_seconds(self) -> float:
        return self._ttl_seconds

    @staticmethod
    def serialize_result(result: UrlInspectionResult) -> dict[str, object]:
        """Serialize a UrlInspectionResult preserving explicit decision, online_status, and provenance."""
        return {
            "canonical_url": result.canonical_url,
            "status": result.status.value,
            "decision": result.decision.value,
            "risk_score": result.risk_score,
            "confidence": result.confidence,
            "reason_code": result.reason_code,
            "online_status": result.online_status.value,
            "inspection_source": result.inspection_source,
            "timestamp_utc": result.timestamp_utc.astimezone(timezone.utc).isoformat(),
            "indicators": list(result.indicators),
            "redirect_chain": list(result.redirect_chain),
            "provider_statuses": [dict(p) for p in result.provider_statuses],
            "redirect_loop_detected": bool(result.redirect_loop_detected),
            "explanation": result.explanation,
        }

    @staticmethod
    def deserialize_result(
        payload: Mapping[str, object],
        *,
        max_age_seconds: float | None = None,
        now_utc: datetime | None = None,
    ) -> UrlInspectionResult:
        """Deserialize a cached URL inspection record without allowing missing/stale SAFE promotion."""
        now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        canonical_url = str(payload.get("canonical_url") or "")

        raw_decision = payload.get("decision")
        try:
            decision = (
                UrlDecisionState(str(raw_decision).strip().upper())
                if isinstance(raw_decision, str) and raw_decision.strip()
                else UrlDecisionState.UNKNOWN
            )
        except ValueError:
            decision = UrlDecisionState.UNKNOWN

        raw_online = payload.get("online_status")
        try:
            online_status = (
                OnlineInspectionStatus(str(raw_online).strip().lower())
                if isinstance(raw_online, str) and raw_online.strip()
                else OnlineInspectionStatus.UNAVAILABLE
            )
        except ValueError:
            online_status = OnlineInspectionStatus.UNAVAILABLE

        raw_status = payload.get("status")
        try:
            event_status = (
                EventStatus(str(raw_status).strip().upper())
                if isinstance(raw_status, str) and raw_status.strip()
                else EventStatus.UNKNOWN
            )
        except ValueError:
            event_status = EventStatus.UNKNOWN

        raw_ind = payload.get("indicators")
        indicators = (
            tuple(str(item) for item in raw_ind)
            if isinstance(raw_ind, (list, tuple))
            else ()
        )
        raw_chain = payload.get("redirect_chain")
        redirect_chain = (
            tuple(str(item) for item in raw_chain)
            if isinstance(raw_chain, (list, tuple))
            else ()
        )
        raw_providers = payload.get("provider_statuses")
        provider_statuses = (
            tuple(dict(p) for p in raw_providers if isinstance(p, Mapping))
            if isinstance(raw_providers, (list, tuple))
            else ()
        )

        reason_code = str(payload.get("reason_code") or "URL_INSUFFICIENT_EVIDENCE_UNKNOWN")
        inspection_source = str(payload.get("inspection_source") or "cache")
        explanation = str(payload.get("explanation") or "")
        redirect_loop = bool(payload.get("redirect_loop_detected", False))

        raw_risk = payload.get("risk_score")
        risk_score = float(raw_risk) if isinstance(raw_risk, (int, float)) else None
        raw_conf = payload.get("confidence")
        confidence = float(raw_conf) if isinstance(raw_conf, (int, float)) else None

        # Verify freshness and required verification timestamp
        raw_ts = payload.get("timestamp_utc")
        parsed_ts: datetime | None = None
        is_stale_or_missing_ts = False
        if isinstance(raw_ts, datetime):
            parsed_ts = raw_ts.astimezone(timezone.utc)
        elif isinstance(raw_ts, str) and raw_ts.strip():
            try:
                parsed_ts = datetime.fromisoformat(raw_ts.strip())
                if parsed_ts.tzinfo is None:
                    parsed_ts = parsed_ts.replace(tzinfo=timezone.utc)
                else:
                    parsed_ts = parsed_ts.astimezone(timezone.utc)
            except ValueError:
                parsed_ts = None
        if parsed_ts is None:
            is_stale_or_missing_ts = True
            parsed_ts = now
        elif max_age_seconds is not None:
            age = (now - parsed_ts).total_seconds()
            if age < -5.0 or age > max_age_seconds:
                is_stale_or_missing_ts = True

        # Preserve adverse verdicts, but never allow stale, incomplete, or
        # unverified cached records to remain SAFE.
        if event_status in {EventStatus.BLOCKED, EventStatus.MALICIOUS}:
            decision = UrlDecisionState.MALICIOUS
        elif event_status == EventStatus.SUSPICIOUS or redirect_loop:
            if decision != UrlDecisionState.MALICIOUS:
                decision = UrlDecisionState.SUSPICIOUS
                event_status = EventStatus.SUSPICIOUS

        if decision == UrlDecisionState.SAFE:
            has_failure = (
                _has_provider_failure(provider_statuses)
                or any(ind in _FAILURE_OR_INCOMPLETE_INDICATORS for ind in indicators)
                or online_status
                in {OnlineInspectionStatus.UNAVAILABLE, OnlineInspectionStatus.INCONCLUSIVE}
            )
            has_positive_evidence = _has_clean_provider(
                provider_statuses
            ) or _has_allowlist_indicator(indicators)
            valid_offline_allowlist = (
                online_status == OnlineInspectionStatus.NOT_CHECKED
                and inspection_source == "local_static"
                and reason_code == "URL_ALLOWLIST_VERIFIED"
                and has_positive_evidence
            )
            valid_online_safe = (
                online_status == OnlineInspectionStatus.CHECKED
                and event_status == EventStatus.BENIGN
                and has_positive_evidence
            )
            if (
                is_stale_or_missing_ts
                or has_failure
                or not (valid_offline_allowlist or valid_online_safe)
            ):
                decision = UrlDecisionState.UNKNOWN
                event_status = EventStatus.UNKNOWN
                confidence = None
                reason_code = "URL_INSUFFICIENT_EVIDENCE_UNKNOWN"
                if is_stale_or_missing_ts:
                    online_status = OnlineInspectionStatus.UNAVAILABLE
                    if "CACHE_ENTRY_STALE_OR_INCOMPLETE" not in indicators:
                        indicators = (*indicators, "CACHE_ENTRY_STALE_OR_INCOMPLETE")

        if decision == UrlDecisionState.UNKNOWN and event_status in {
            EventStatus.BENIGN,
            EventStatus.SAFE,
        }:
            event_status = EventStatus.UNKNOWN

        return UrlInspectionResult(
            canonical_url=canonical_url,
            status=event_status,
            risk_score=risk_score,
            indicators=indicators,
            redirect_chain=redirect_chain,
            explanation=explanation,
            decision=decision,
            confidence=confidence,
            reason_code=reason_code,
            online_status=online_status,
            inspection_source=inspection_source,
            timestamp_utc=parsed_ts,
            provider_statuses=provider_statuses,
            redirect_loop_detected=redirect_loop,
            cache_hit=True,
        )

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
