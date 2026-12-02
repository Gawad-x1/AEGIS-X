"""SmartURLInspector orchestrating parsing, SSRF guard, redirects, intel, and scoring (AX-608)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import uuid

from ai_engine.contracts import UrlInspectionResult
from ai_engine.fusion.schemas import (
    EventStatus,
    EventType,
    PrivacyClassification,
    QualityStatus,
    SecurityEvent,
)
from ai_engine.url.classifier import UrlLexicalClassifier
from ai_engine.url.features import extract_lexical_features
from ai_engine.url.parser import UrlParseError, parse_and_canonicalize_url
from ai_engine.url.resolver import SafeRedirectResolver
from ai_engine.url.sandbox import StubUnavailableSandbox, UrlSandboxInterface
from ai_engine.url.ssrf import SsrfBlockedError, SsrfGuard
from ai_engine.url.threat_intel import CompositeThreatIntel, ThreatIntelVerdict


class SmartURLInspector:
    """SSRF-safe URL intelligence inspector implementing ai_engine.contracts.UrlInspector."""

    def __init__(
        self,
        *,
        ssrf_guard: SsrfGuard | None = None,
        resolver: SafeRedirectResolver | None = None,
        threat_intel: CompositeThreatIntel | None = None,
        classifier: UrlLexicalClassifier | None = None,
        sandbox: UrlSandboxInterface | None = None,
    ) -> None:
        self._ssrf = ssrf_guard or SsrfGuard()
        self._resolver = resolver or SafeRedirectResolver(ssrf_guard=self._ssrf)
        self._intel = threat_intel or CompositeThreatIntel()
        self._classifier = classifier or UrlLexicalClassifier()
        self._sandbox = sandbox or StubUnavailableSandbox(ssrf_guard=self._ssrf)

    def inspect(
        self,
        raw_url: str,
        *,
        allow_sandbox_fetch: bool = False,
    ) -> UrlInspectionResult:
        """Canonicalize, SSRF-validate, inspect redirects/intel, and explain URL risk."""
        try:
            parsed = parse_and_canonicalize_url(raw_url)
        except UrlParseError as exc:
            return UrlInspectionResult(
                canonical_url="",
                status=EventStatus.BLOCKED,
                risk_score=1.0,
                indicators=(f"PARSE_REJECTED:{exc.code.value}",),
                redirect_chain=(),
                explanation=f"URL rejected by strict parser: {exc.message}",
            )

        # Static SSRF pre-check (schemes, metadata hostnames, IP literals)
        try:
            self._ssrf.validate_parsed_url(parsed, resolve_dns=allow_sandbox_fetch)
        except SsrfBlockedError as exc:
            return UrlInspectionResult(
                canonical_url=parsed.canonical_url,
                status=EventStatus.BLOCKED,
                risk_score=1.0,
                indicators=(f"SSRF_BLOCKED:{exc.reason.value}",),
                redirect_chain=(parsed.canonical_url,),
                explanation=f"Blocked unsafe/internal URL destination: {exc.message}",
            )

        target_parsed = parsed
        redirect_urls: list[str] = [parsed.canonical_url]
        executable_mime = False
        truncated_redirects = False
        extra_indicators: list[str] = []

        if allow_sandbox_fetch:
            resolution = self._resolver.resolve(parsed)
            if resolution.redirect_chain:
                redirect_urls = [hop.url for hop in resolution.redirect_chain]
            if resolution.blocked_by_ssrf:
                return UrlInspectionResult(
                    canonical_url=parsed.canonical_url,
                    status=EventStatus.BLOCKED,
                    risk_score=1.0,
                    indicators=("SSRF_REDIRECT_BLOCKED",),
                    redirect_chain=tuple(redirect_urls),
                    explanation=f"Redirect chain blocked by SSRF guard: {resolution.block_reason}",
                )
            if resolution.final_parsed is not None:
                target_parsed = resolution.final_parsed
            executable_mime = resolution.executable_payload_detected
            truncated_redirects = resolution.truncated_max_redirects
            if resolution.content_limit_exceeded:
                extra_indicators.append("CONTENT_SIZE_LIMIT_EXCEEDED")
            if resolution.fetch_error:
                extra_indicators.append("REDIRECT_FETCH_INCOMPLETE")

            sandbox_res = self._sandbox.inspect_in_sandbox(target_parsed)
            extra_indicators.extend(sandbox_res.indicators)
            if sandbox_res.form_password_field_detected:
                extra_indicators.append("SANDBOX_CREDENTIAL_FORM_DETECTED")

        features = extract_lexical_features(target_parsed)
        intel_entries = self._intel.query_all(target_parsed)
        score_res = self._classifier.predict(
            features,
            intel_entries=intel_entries,
            executable_mime_detected=executable_mime,
            truncated_redirects=truncated_redirects,
        )

        all_indicators = tuple(dict.fromkeys([*score_res.indicators, *extra_indicators]))
        cfg = self._classifier.config

        has_allowlist_clean = any(
            e.verdict == ThreatIntelVerdict.CLEAN for e in intel_entries
        )

        if score_res.risk_score >= cfg.malicious_threshold:
            status = EventStatus.MALICIOUS
        elif score_res.risk_score >= cfg.suspicious_threshold:
            status = EventStatus.SUSPICIOUS
        elif (
            not all_indicators
            and not intel_entries
            and not allow_sandbox_fetch
        ):
            # Honest uncertainty when no allowlist/intel or sandbox evidence exists
            status = EventStatus.UNKNOWN if features.is_known_shortener else EventStatus.BENIGN
        elif has_allowlist_clean and score_res.risk_score < cfg.suspicious_threshold:
            status = EventStatus.BENIGN
        else:
            status = EventStatus.BENIGN

        if features.is_known_shortener and not allow_sandbox_fetch:
            status = EventStatus.SUSPICIOUS
            all_indicators = tuple(
                dict.fromkeys([*all_indicators, "UNEXPANDED_SHORT_URL"])
            )

        explanation = self._format_explanation(
            canonical_url=target_parsed.canonical_url,
            status=status,
            risk_score=score_res.risk_score,
            indicators=all_indicators,
            intel_count=len(intel_entries),
            redirect_hops=max(0, len(redirect_urls) - 1),
        )

        return UrlInspectionResult(
            canonical_url=target_parsed.canonical_url,
            status=status,
            risk_score=score_res.risk_score,
            indicators=all_indicators,
            redirect_chain=tuple(redirect_urls),
            explanation=explanation,
        )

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
            confidence = 0.5
            risk_score: float | None = result.risk_score
        else:
            risk_score = round(result.risk_score, 6)
            confidence = round(max(risk_score, 1.0 - risk_score), 6)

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
                "indicator_count": len(result.indicators),
                "redirect_hops": max(0, len(result.redirect_chain) - 1),
                "indicators": list(result.indicators),
            },
        )

    @staticmethod
    def _format_explanation(
        *,
        canonical_url: str,
        status: EventStatus,
        risk_score: float,
        indicators: tuple[str, ...],
        intel_count: int,
        redirect_hops: int,
    ) -> str:
        if not indicators:
            return (
                f"URL '{canonical_url}' classified {status.value} (risk={risk_score:.2f}; "
                f"redirects={redirect_hops}, intel_sources={intel_count}). "
                "No structural risk indicators detected."
            )
        return (
            f"URL '{canonical_url}' classified {status.value} (risk={risk_score:.2f}; "
            f"redirects={redirect_hops}, intel_sources={intel_count}). "
            f"Indicators: {', '.join(indicators)}."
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
