"""SmartURLInspector orchestrating parsing, SSRF guard, redirects, intel, and scoring (AX-608)."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import hashlib
import uuid

from ai_engine.contracts import (
    OnlineInspectionStatus,
    UrlDecisionState,
    UrlInspectionResult,
)
from ai_engine.fusion.schemas import (
    EventStatus,
    EventType,
    PrivacyClassification,
    QualityStatus,
    SecurityEvent,
)
from ai_engine.url.classifier import UrlLexicalClassifier
from ai_engine.url.decision import (
    HybridUrlRiskDecisionEngine,
    LocalUrlEvidence,
    OnlineUrlEvidence,
    UrlInspectionCache,
)
from ai_engine.url.features import extract_lexical_features
from ai_engine.url.parser import UrlParseError, UrlParseErrorCode, parse_and_canonicalize_url
from ai_engine.url.resolver import SafeRedirectResolver
from ai_engine.url.sandbox import StubUnavailableSandbox, UrlSandboxInterface
from ai_engine.url.ssrf import SsrfBlockedError, SsrfGuard
from ai_engine.url.threat_intel import (
    CompositeThreatIntel,
    LocalThreatFeedAdapter,
    ThreatIntelEntry,
    ThreatIntelVerdict,
)


class SmartURLInspector:
    """SSRF-safe hybrid URL intelligence inspector implementing ai_engine.contracts.UrlInspector."""

    def __init__(
        self,
        *,
        ssrf_guard: SsrfGuard | None = None,
        resolver: SafeRedirectResolver | None = None,
        threat_intel: CompositeThreatIntel | None = None,
        classifier: UrlLexicalClassifier | None = None,
        sandbox: UrlSandboxInterface | None = None,
        cache: UrlInspectionCache | None = None,
    ) -> None:
        self._ssrf = ssrf_guard or SsrfGuard()
        self._resolver = resolver or SafeRedirectResolver(ssrf_guard=self._ssrf)
        self._intel = threat_intel or CompositeThreatIntel()
        self._classifier = classifier or UrlLexicalClassifier()
        self._sandbox = sandbox or StubUnavailableSandbox(ssrf_guard=self._ssrf)
        self._cache = cache

    @staticmethod
    def _provider_status_record(entry: ThreatIntelEntry) -> dict[str, object]:
        if entry.verdict == ThreatIntelVerdict.LOOKUP_FAILED:
            provider_status = OnlineInspectionStatus.UNAVAILABLE.value
        elif entry.verdict == ThreatIntelVerdict.UNKNOWN:
            provider_status = OnlineInspectionStatus.INCONCLUSIVE.value
        else:
            provider_status = OnlineInspectionStatus.CHECKED.value
        return {
            "provider": entry.source_name,
            "status": provider_status,
            "verdict": entry.verdict.value,
            "queried_at_utc": entry.queried_at_utc.isoformat(),
        }

    def inspect(
        self,
        raw_url: str,
        *,
        allow_sandbox_fetch: bool = False,
        local_evidence: LocalUrlEvidence | None = None,
    ) -> UrlInspectionResult:
        """Canonicalize, SSRF-validate, inspect local/online signals, and fuse four-state verdict."""
        now_utc = datetime.now(timezone.utc)
        try:
            parsed = parse_and_canonicalize_url(raw_url)
        except UrlParseError as exc:
            outcome = HybridUrlRiskDecisionEngine.decide(
                LocalUrlEvidence(
                    decision=UrlDecisionState.UNKNOWN,
                    risk_score=1.0,
                    confidence=1.0,
                    indicators=(f"PARSE_REJECTED:{exc.code.value}",),
                    parse_rejected=True,
                    unsupported_scheme=(exc.code == UrlParseErrorCode.UNSUPPORTED_SCHEME),
                    reason_code="URL_UNSUPPORTED_SCHEME"
                    if exc.code == UrlParseErrorCode.UNSUPPORTED_SCHEME
                    else "URL_UNSAFE_OR_MALFORMED",
                    timestamp_utc=now_utc,
                ),
                now_utc=now_utc,
            )
            return UrlInspectionResult(
                canonical_url="",
                status=outcome.event_status,
                risk_score=outcome.risk_score,
                indicators=outcome.indicators,
                redirect_chain=(),
                explanation=f"URL rejected by strict parser: {exc.message}",
                decision=outcome.decision,
                confidence=outcome.confidence,
                reason_code=outcome.reason_code,
                online_status=OnlineInspectionStatus.NOT_CHECKED,
                inspection_source="local_static",
                timestamp_utc=now_utc,
            )

        # Static SSRF pre-check (schemes, metadata hostnames, IP literals, and DNS when resolving)
        try:
            self._ssrf.validate_parsed_url(parsed, resolve_dns=allow_sandbox_fetch)
        except SsrfBlockedError as exc:
            outcome = HybridUrlRiskDecisionEngine.decide(
                LocalUrlEvidence(
                    decision=UrlDecisionState.MALICIOUS,
                    risk_score=1.0,
                    confidence=1.0,
                    indicators=(f"SSRF_BLOCKED:{exc.reason.value}",),
                    ssrf_blocked=True,
                    reason_code="URL_SSRF_PRIVATE_TARGET",
                    timestamp_utc=now_utc,
                ),
                canonical_url=parsed.canonical_url,
                now_utc=now_utc,
            )
            return UrlInspectionResult(
                canonical_url=parsed.canonical_url,
                status=outcome.event_status,
                risk_score=outcome.risk_score,
                indicators=outcome.indicators,
                redirect_chain=(parsed.canonical_url,),
                explanation=f"Blocked unsafe/internal URL destination: {exc.message}",
                decision=outcome.decision,
                confidence=outcome.confidence,
                reason_code=outcome.reason_code,
                online_status=OnlineInspectionStatus.CHECKED
                if allow_sandbox_fetch
                else OnlineInspectionStatus.NOT_CHECKED,
                inspection_source="hybrid_backend"
                if allow_sandbox_fetch
                else "local_static",
                timestamp_utc=now_utc,
            )

        cache_key: str | None = None
        if self._cache is not None and local_evidence is None:
            cache_key = UrlInspectionCache.make_key(
                parsed.canonical_url, allow_sandbox_fetch=allow_sandbox_fetch
            )
            cached = self._cache.get(cache_key)
            if isinstance(cached, UrlInspectionResult):
                return UrlInspectionCache.deserialize_result(
                    UrlInspectionCache.serialize_result(cached),
                    max_age_seconds=self._cache.ttl_seconds,
                    now_utc=now_utc,
                )
            if isinstance(cached, Mapping):
                return UrlInspectionCache.deserialize_result(
                    cached,
                    max_age_seconds=self._cache.ttl_seconds,
                    now_utc=now_utc,
                )

        target_parsed = parsed
        redirect_urls: list[str] = [parsed.canonical_url]
        executable_mime = False
        truncated_redirects = False
        redirect_loop_detected = False
        redirect_fetch_error = False
        sandbox_cred_form = False
        sandbox_exec_artifact = False
        sandbox_failed = False
        sandbox_executed = False
        sandbox_available = False
        extra_indicators: list[str] = []

        if allow_sandbox_fetch:
            resolution = self._resolver.resolve(parsed)
            if resolution.redirect_chain:
                redirect_urls = [hop.url for hop in resolution.redirect_chain]
            if resolution.blocked_by_ssrf:
                outcome = HybridUrlRiskDecisionEngine.decide(
                    local_evidence
                    or LocalUrlEvidence(
                        decision=UrlDecisionState.UNKNOWN,
                        risk_score=None,
                        confidence=None,
                        indicators=(),
                    ),
                    OnlineUrlEvidence(
                        status=OnlineInspectionStatus.CHECKED,
                        decision=UrlDecisionState.MALICIOUS,
                        risk_score=1.0,
                        confidence=1.0,
                        indicators=("SSRF_REDIRECT_BLOCKED",),
                        redirect_ssrf_blocked=True,
                    ),
                    canonical_url=parsed.canonical_url,
                    now_utc=now_utc,
                )
                return UrlInspectionResult(
                    canonical_url=parsed.canonical_url,
                    status=outcome.event_status,
                    risk_score=outcome.risk_score,
                    indicators=outcome.indicators,
                    redirect_chain=tuple(redirect_urls),
                    explanation=f"Redirect chain blocked by SSRF guard: {resolution.block_reason}",
                    decision=outcome.decision,
                    confidence=outcome.confidence,
                    reason_code=outcome.reason_code,
                    online_status=OnlineInspectionStatus.CHECKED,
                    inspection_source="hybrid_backend",
                    timestamp_utc=now_utc,
                )
            if resolution.final_parsed is not None:
                target_parsed = resolution.final_parsed
            executable_mime = resolution.executable_payload_detected
            truncated_redirects = resolution.truncated_max_redirects
            redirect_loop_detected = resolution.redirect_loop_detected
            if resolution.content_limit_exceeded:
                extra_indicators.append("CONTENT_SIZE_LIMIT_EXCEEDED")
            if redirect_loop_detected:
                extra_indicators.append("REDIRECT_LOOP_DETECTED")
            if resolution.fetch_error:
                redirect_fetch_error = True
                extra_indicators.append("REDIRECT_FETCH_INCOMPLETE")

            sandbox_res = self._sandbox.inspect_in_sandbox(target_parsed)
            sandbox_executed = sandbox_res.executed_in_sandbox
            sandbox_available = sandbox_res.available
            extra_indicators.extend(sandbox_res.indicators)
            if sandbox_res.form_password_field_detected:
                sandbox_cred_form = True
                extra_indicators.append("SANDBOX_CREDENTIAL_FORM_DETECTED")
            if "SANDBOX_EXECUTABLE_ARTIFACT_DETECTED" in sandbox_res.indicators:
                sandbox_exec_artifact = True
            if "SANDBOX_FETCH_FAILED" in sandbox_res.indicators:
                sandbox_failed = True

        features = extract_lexical_features(target_parsed)
        intel_entries = self._intel.query_all(target_parsed, now_utc=now_utc)
        score_res = self._classifier.predict(
            features,
            intel_entries=intel_entries,
            executable_mime_detected=executable_mime,
            truncated_redirects=truncated_redirects,
        )

        # Also run local lexical prediction cleanly without intel to derive unbiased local decision
        local_only_score = self._classifier.predict(features)
        cfg = self._classifier.config

        if features.is_known_shortener and not allow_sandbox_fetch:
            extra_indicators.append("UNEXPANDED_SHORT_URL")

        all_indicators = tuple(dict.fromkeys([*score_res.indicators, *extra_indicators]))

        provider_statuses = tuple(
            self._provider_status_record(e) for e in intel_entries
        )
        intel_malicious = any(
            e.verdict == ThreatIntelVerdict.MALICIOUS for e in intel_entries
        )
        intel_suspicious = any(
            e.verdict == ThreatIntelVerdict.SUSPICIOUS for e in intel_entries
        )
        intel_has_failure = any(
            e.verdict == ThreatIntelVerdict.LOOKUP_FAILED for e in intel_entries
        )
        adapters = getattr(self._intel, "_adapters", ())
        has_adapter_map = len(adapters) == len(intel_entries)
        local_intel_entries = (
            [
                e
                for i, e in enumerate(intel_entries)
                if isinstance(adapters[i], LocalThreatFeedAdapter)
            ]
            if has_adapter_map
            else []
        )
        remote_intel_entries = (
            [
                e
                for i, e in enumerate(intel_entries)
                if not isinstance(adapters[i], LocalThreatFeedAdapter)
            ]
            if has_adapter_map
            else list(intel_entries)
        )
        remote_intel_clean = (
            any(e.verdict == ThreatIntelVerdict.CLEAN for e in remote_intel_entries)
            and not intel_has_failure
            and not intel_malicious
            and not intel_suspicious
        )

        # Derive server-side lexical assessment always, then safely merge client evidence if supplied
        local_allowlist_clean = (
            any(e.verdict == ThreatIntelVerdict.CLEAN for e in local_intel_entries)
            and not intel_malicious
            and not intel_suspicious
        )
        if local_only_score.risk_score >= cfg.malicious_threshold:
            server_dec = UrlDecisionState.MALICIOUS
            server_conf: float | None = round(
                max(local_only_score.risk_score, 1.0 - local_only_score.risk_score), 6
            )
            server_reason = (
                "URL_HOMOGLYPH_BRAND_SPOOF"
                if (features.is_homoglyph_brand or features.mixed_script_homograph)
                else "URL_MALICIOUS_CONFIRMED"
            )
        elif (
            local_only_score.risk_score >= cfg.suspicious_threshold
            or (features.is_known_shortener and not allow_sandbox_fetch)
        ):
            server_dec = UrlDecisionState.SUSPICIOUS
            server_conf = round(
                max(local_only_score.risk_score, 1.0 - local_only_score.risk_score), 6
            )
            server_reason = (
                "URL_BRAND_TYPOSQUAT"
                if features.brand_lookalike_detected
                else "URL_SHORTENER_UNEXPANDED"
                if features.is_known_shortener
                else "URL_ML_FLAGGED"
            )
        elif local_allowlist_clean:
            server_dec = UrlDecisionState.SAFE
            server_conf = 0.85
            server_reason = "URL_ALLOWLIST_VERIFIED"
        else:
            server_dec = UrlDecisionState.UNKNOWN
            server_conf = None
            server_reason = "URL_INSUFFICIENT_EVIDENCE"

        if local_evidence is not None:
            client_dec = (
                UrlDecisionState.UNKNOWN
                if (
                    local_evidence.decision == UrlDecisionState.SAFE
                    and not local_evidence.allowlist_verified
                )
                else local_evidence.decision
            )
            rank = {
                UrlDecisionState.MALICIOUS: 3,
                UrlDecisionState.SUSPICIOUS: 2,
                UrlDecisionState.UNKNOWN: 1,
                UrlDecisionState.SAFE: 0,
            }
            merged_dec = (
                server_dec if rank[server_dec] >= rank[client_dec] else client_dec
            )
            merged_indicators = tuple(
                dict.fromkeys([*local_evidence.indicators, *local_only_score.indicators])
            )
            merged_score_candidates = [
                s
                for s in (local_evidence.risk_score, local_only_score.risk_score)
                if s is not None
            ]
            effective_local = LocalUrlEvidence(
                decision=merged_dec,
                risk_score=max(merged_score_candidates) if merged_score_candidates else None,
                confidence=(
                    server_conf
                    if rank[server_dec] >= rank[client_dec]
                    else local_evidence.confidence
                ),
                indicators=merged_indicators,
                ssrf_blocked=local_evidence.ssrf_blocked,
                parse_rejected=local_evidence.parse_rejected,
                unsupported_scheme=local_evidence.unsupported_scheme,
                allowlist_verified=local_evidence.allowlist_verified
                or local_allowlist_clean,
                is_shortener=local_evidence.is_shortener or features.is_known_shortener,
                reason_code=(
                    server_reason
                    if rank[server_dec] > rank[client_dec]
                    else local_evidence.reason_code
                ),
                timestamp_utc=local_evidence.timestamp_utc,
            )
        else:
            effective_local = LocalUrlEvidence(
                decision=server_dec,
                risk_score=local_only_score.risk_score,
                confidence=server_conf,
                indicators=local_only_score.indicators,
                allowlist_verified=local_allowlist_clean,
                is_shortener=features.is_known_shortener,
                reason_code=server_reason,
                timestamp_utc=now_utc,
            )

        # Derive online deep inspection status and verdict independently from offline allowlists
        has_remote_adapters = any(
            not isinstance(a, LocalThreatFeedAdapter) for a in adapters
        )
        remote_ran = allow_sandbox_fetch or has_remote_adapters
        if not remote_ran:
            online_status = OnlineInspectionStatus.NOT_CHECKED
            online_dec: UrlDecisionState | None = None
        elif intel_malicious or executable_mime or sandbox_exec_artifact or sandbox_cred_form:
            online_status = OnlineInspectionStatus.CHECKED
            online_dec = UrlDecisionState.MALICIOUS
        elif intel_suspicious or redirect_loop_detected or truncated_redirects:
            online_status = OnlineInspectionStatus.CHECKED
            online_dec = UrlDecisionState.SUSPICIOUS
        elif intel_has_failure or redirect_fetch_error or sandbox_failed:
            online_status = OnlineInspectionStatus.UNAVAILABLE
            online_dec = None
        elif remote_intel_clean and not redirect_fetch_error:
            online_status = OnlineInspectionStatus.CHECKED
            online_dec = UrlDecisionState.SAFE
        else:
            # Empty reputation / absence of remote allowlist hit stays INCONCLUSIVE & UNKNOWN (never SAFE)
            online_status = OnlineInspectionStatus.INCONCLUSIVE
            online_dec = UrlDecisionState.UNKNOWN

        online_ev = OnlineUrlEvidence(
            status=online_status,
            decision=online_dec,
            risk_score=score_res.risk_score if remote_ran else None,
            confidence=(
                round(max(score_res.risk_score, 1.0 - score_res.risk_score), 6)
                if remote_ran
                and online_dec in {UrlDecisionState.SAFE, UrlDecisionState.SUSPICIOUS, UrlDecisionState.MALICIOUS}
                else None
            ),
            indicators=all_indicators,
            redirect_loop_detected=redirect_loop_detected,
            truncated_redirects=truncated_redirects,
            redirect_fetch_error=redirect_fetch_error,
            executable_mime_detected=executable_mime,
            sandbox_credential_form=sandbox_cred_form,
            sandbox_executable_artifact=sandbox_exec_artifact,
            sandbox_fetch_failed=sandbox_failed,
            threat_intel_clean=remote_intel_clean,
            threat_intel_malicious=intel_malicious,
            threat_intel_suspicious=intel_suspicious,
            threat_intel_has_failure=intel_has_failure,
            provider_statuses=provider_statuses,
            timestamp_utc=now_utc,
        )

        outcome = HybridUrlRiskDecisionEngine.decide(
            effective_local,
            online_ev,
            canonical_url=target_parsed.canonical_url,
            now_utc=now_utc,
        )

        explanation = self._format_explanation(
            canonical_url=target_parsed.canonical_url,
            decision=outcome.decision,
            status=outcome.event_status,
            online_status=outcome.online_status,
            risk_score=outcome.risk_score if outcome.risk_score is not None else score_res.risk_score,
            indicators=outcome.indicators,
            intel_count=len(intel_entries),
            redirect_hops=max(0, len(redirect_urls) - 1),
        )

        result = UrlInspectionResult(
            canonical_url=target_parsed.canonical_url,
            status=outcome.event_status,
            risk_score=outcome.risk_score,
            indicators=outcome.indicators,
            redirect_chain=tuple(redirect_urls),
            explanation=explanation,
            decision=outcome.decision,
            confidence=outcome.confidence,
            reason_code=outcome.reason_code,
            online_status=outcome.online_status,
            inspection_source="hybrid_backend" if remote_ran else "local_static",
            timestamp_utc=now_utc,
            provider_statuses=provider_statuses,
            redirect_loop_detected=redirect_loop_detected,
            cache_hit=False,
        )
        if cache_key is not None and self._cache is not None:
            self._cache.put(cache_key, result)
        return result

    def to_security_event(
        self,
        result: UrlInspectionResult,
        *,
        correlation_id: str | None = None,
        event_time_utc: datetime | None = None,
    ) -> SecurityEvent:
        """Convert UrlInspectionResult into a privacy-safe canonical SecurityEvent."""
        ts = (event_time_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now = datetime.now(timezone.utc)
        url_digest = hashlib.sha256(result.canonical_url.encode("utf-8")).hexdigest()[:16]

        if result.status == EventStatus.UNKNOWN or result.risk_score is None:
            confidence = result.confidence
            risk_score: float | None = result.risk_score
        else:
            risk_score = round(result.risk_score, 6)
            confidence = (
                result.confidence
                if result.confidence is not None
                else round(max(risk_score, 1.0 - risk_score), 6)
            )

        return SecurityEvent(
            event_id=f"url-{uuid.uuid4().hex[:12]}",
            event_type=EventType.URL_INSPECTION,
            source_module="smart_url_inspector",
            event_time_utc=ts,
            ingest_time_utc=now,
            confidence=confidence,
            risk_score=risk_score,
            model_version=self._classifier.config.model_version,
            status=result.status,
            quality_status=QualityStatus.NOT_APPLICABLE,
            evidence_reference=f"url-sha256-{url_digest}",
            privacy_classification=PrivacyClassification.PSEUDONYMIZED_RISK,
            correlation_id=correlation_id,
            attributes={
                "url_decision": result.decision.value,
                "online_status": result.online_status.value,
                "reason_code": result.reason_code,
                "inspection_source": result.inspection_source,
                "provider_count": len(result.provider_statuses),
                "indicator_count": len(result.indicators),
                "redirect_hops": max(0, len(result.redirect_chain) - 1),
                "indicators": list(result.indicators),
            },
        )

    @staticmethod
    def _describe_indicator(ind: str) -> str:
        if ind.startswith("BRAND_LOOKALIKE:"):
            brand = ind.split(":", 1)[1]
            return f"domain visually or lexically impersonates protected brand '{brand}'"
        if ind.startswith("EXECUTABLE_URL_SUFFIX:"):
            ext = ind.split(":", 1)[1]
            return f"links directly to an executable payload ({ext})"
        if ind.startswith("THREAT_INTEL_MALICIOUS:"):
            src = ind.split(":", 1)[1]
            return f"matched local threat-intelligence blocklist ({src})"
        if ind.startswith("THREAT_INTEL_SUSPICIOUS:"):
            src = ind.split(":", 1)[1]
            return f"flagged suspicious by threat intelligence ({src})"
        if ind.startswith("THREAT_INTEL_ALLOWLIST:"):
            src = ind.split(":", 1)[1]
            return f"verified against clean domain allowlist ({src})"
        descriptions = {
            "TYPOSQUAT_SUBSTITUTION": "uses character/leetspeak substitution (e.g., 1->l/i, 0->o, rn->m)",
            "TYPOSQUAT_INSERTION_DELETION": "uses single-character insertion or omission typosquatting",
            "TYPOSQUAT_TRANSPOSITION": "swaps adjacent characters to mimic a known brand",
            "HOMOGLYPH_BRAND_IMPERSONATION": "uses non-Latin Unicode/Punycode confusable characters to spoof a brand",
            "MISLEADING_SUBDOMAIN_IMPERSONATION": "places a trusted brand name in subdomains of an unrelated domain",
            "BRAND_IMPERSONATION_LOOKALIKE": "combines a protected brand token with lure terms on an unofficial domain",
            "MIXED_SCRIPT_IDN_HOMOGRAPH": "mixes multiple Unicode scripts inside a single domain label",
            "IDN_PUNYCODE_DOMAIN": "uses an internationalized Punycode (xn--) domain",
            "HIGH_RISK_TLD": "registered under a high-abuse top-level domain",
            "OBFUSCATED_IP_HOST": "obfuscates the target IP address (integer/hex/octal encoding)",
            "RAW_IP_LITERAL_HOST": "points directly to a raw IP literal instead of a domain name",
            "EMBEDDED_CREDENTIAL_USERINFO": "embeds userinfo credentials before '@' to disguise the true host",
            "NON_STANDARD_PORT": "uses a non-standard TCP port",
            "EXECUTABLE_MIME_PAYLOAD": "server response advertises an executable MIME payload",
            "URL_SHORTENER_UNEXPANDED_OR_REDIRECT": "uses a URL shortener hiding the final destination",
            "UNEXPANDED_SHORT_URL": "shortened link destination was not expanded offline",
        }
        return descriptions.get(ind, ind.lower().replace("_", " "))

    @classmethod
    def _format_explanation(
        cls,
        *,
        canonical_url: str,
        decision: UrlDecisionState,
        status: EventStatus,
        online_status: OnlineInspectionStatus,
        risk_score: float,
        indicators: tuple[str, ...],
        intel_count: int,
        redirect_hops: int,
    ) -> str:
        if not indicators:
            if decision == UrlDecisionState.UNKNOWN:
                return (
                    f"URL '{canonical_url}' classified {decision.value} "
                    f"(risk={risk_score:.2f}; online={online_status.value}, "
                    f"redirects={redirect_hops}, intel_sources={intel_count}). "
                    "Could not be verified as safe due to insufficient evidence or missing threat-intel allowlist."
                )
            return (
                f"URL '{canonical_url}' classified {decision.value} ({status.value}, "
                f"risk={risk_score:.2f}; online={online_status.value}, "
                f"redirects={redirect_hops}, intel_sources={intel_count}). "
                "No structural risk, typosquatting, homoglyph, or threat indicators detected."
            )
        reasons = "; ".join(cls._describe_indicator(ind) for ind in indicators)
        return (
            f"URL '{canonical_url}' classified {decision.value} ({status.value}, "
            f"risk={risk_score:.2f}; online={online_status.value}, "
            f"redirects={redirect_hops}, intel_sources={intel_count}). "
            f"Reasons: {reasons}. Indicators: {', '.join(indicators)}."
        )


def _cli_main() -> None:
    import argparse
    from dataclasses import asdict
    import json

    parser = argparse.ArgumentParser(description="AEGIS-X Isolated URL Inspector")
    parser.add_argument("--url", required=True, help="URL to inspect safely")
    parser.add_argument(
        "--allow-sandbox-fetch",
        action="store_true",
        help="Enable SSRF-guarded redirect expansion inside isolated worker",
    )
    args = parser.parse_args()
    result = SmartURLInspector().inspect(
        args.url, allow_sandbox_fetch=bool(args.allow_sandbox_fetch)
    )
    payload = asdict(result)
    payload["status"] = result.status.value
    print(json.dumps(payload, indent=2, sort_keys=True))


if __name__ == "__main__":
    _cli_main()
