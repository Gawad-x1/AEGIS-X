"""Interpretable lexical + threat-intel URL classifier (AX-606).

Avoids simplistic keyword-only or length/HTTPS-only heuristics: legitimate
long HTTPS URLs containing 'login' or 'bank' stay BENIGN/UNKNOWN unless
independent structural, homograph, payload, or threat-intel indicators exist.
"""

from __future__ import annotations

from dataclasses import dataclass
import math

from pydantic import BaseModel, ConfigDict, Field

from ai_engine.url.features import UrlLexicalFeatures
from ai_engine.url.threat_intel import ThreatIntelEntry, ThreatIntelVerdict


class UrlClassifierConfig(BaseModel):
    """Versioned logistic/additive scoring configuration for URL classification."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    model_version: str = Field(default="url-lex-baseline-1.0.0", min_length=1)
    threshold_source: str = Field(
        default="initial-structural-policy-pending-urlhaus-phishtank-eval",
        min_length=1,
    )
    is_placeholder: bool = True

    suspicious_threshold: float = Field(default=0.35, gt=0.0, lt=1.0)
    malicious_threshold: float = Field(default=0.70, gt=0.0, lt=1.0)

    # Structural indicator weights (note: URL length, HTTPS, and 'login'/'bank' have 0 weight)
    bias: float = -3.0
    weight_mixed_script_homograph: float = 3.2
    weight_homoglyph_brand: float = 2.6
    weight_brand_lookalike: float = 2.6
    weight_executable_extension: float = 2.8
    weight_obfuscated_ip: float = 2.9
    weight_ip_literal: float = 1.8
    weight_embedded_userinfo: float = 2.4
    weight_non_standard_port: float = 1.1
    weight_idn_punycode: float = 1.0
    weight_high_risk_tld: float = 1.6
    weight_high_subdomain_depth: float = 0.8  # >= 4 subdomains
    weight_high_entropy_host: float = 0.7  # entropy >= 4.0
    weight_known_shortener: float = 0.9


@dataclass(frozen=True)
class UrlClassificationScore:
    """Calibrated classification score and triggered risk indicators."""

    risk_score: float
    indicators: tuple[str, ...]
    model_version: str


class UrlLexicalClassifier:
    """Deterministic interpretable classifier over UrlLexicalFeatures + threat intel."""

    def __init__(self, config: UrlClassifierConfig | None = None) -> None:
        self._config = config or UrlClassifierConfig()

    @property
    def config(self) -> UrlClassifierConfig:
        return self._config

    def predict(
        self,
        features: UrlLexicalFeatures,
        *,
        intel_entries: tuple[ThreatIntelEntry, ...] = (),
        executable_mime_detected: bool = False,
        truncated_redirects: bool = False,
    ) -> UrlClassificationScore:
        """Compute bounded risk score in [0.0, 1.0] with explicit risk indicators."""
        logit = self._config.bias
        indicators: list[str] = []

        if features.mixed_script_homograph:
            logit += self._config.weight_mixed_script_homograph
            indicators.append("MIXED_SCRIPT_IDN_HOMOGRAPH")
        if features.is_idn_punycode:
            logit += self._config.weight_idn_punycode
            indicators.append("IDN_PUNYCODE_DOMAIN")
        if features.brand_lookalike_detected:
            logit += self._config.weight_brand_lookalike
            indicators.append(
                f"BRAND_LOOKALIKE:{features.matched_brand_lookalike or 'unknown'}"
            )
            if features.brand_lookalike_mechanism:
                indicators.append(features.brand_lookalike_mechanism)
        if features.is_homoglyph_brand:
            logit += self._config.weight_homoglyph_brand
        if features.is_high_risk_tld:
            logit += self._config.weight_high_risk_tld
            indicators.append("HIGH_RISK_TLD")
        if features.has_executable_extension:
            logit += self._config.weight_executable_extension
            indicators.append(f"EXECUTABLE_URL_SUFFIX:{features.executable_extension}")
        if executable_mime_detected:
            logit += self._config.weight_executable_extension
            indicators.append("EXECUTABLE_MIME_PAYLOAD")
        if features.is_obfuscated_ip:
            logit += self._config.weight_obfuscated_ip
            indicators.append("OBFUSCATED_IP_HOST")
        elif features.is_ip_literal:
            logit += self._config.weight_ip_literal
            indicators.append("RAW_IP_LITERAL_HOST")
        if features.has_embedded_userinfo:
            logit += self._config.weight_embedded_userinfo
            indicators.append("EMBEDDED_CREDENTIAL_USERINFO")
        if features.has_non_standard_port:
            logit += self._config.weight_non_standard_port
            indicators.append("NON_STANDARD_PORT")
        if features.subdomain_count >= 4:
            logit += self._config.weight_high_subdomain_depth
            indicators.append("EXCESSIVE_SUBDOMAIN_DEPTH")
        if features.domain_entropy >= 4.0 and features.host_length >= 18:
            logit += self._config.weight_high_entropy_host
            indicators.append("HIGH_DOMAIN_ENTROPY")
        if features.is_known_shortener:
            logit += self._config.weight_known_shortener
            indicators.append("URL_SHORTENER_UNEXPANDED_OR_REDIRECT")
        if truncated_redirects:
            logit += 1.0
            indicators.append("EXCESSIVE_REDIRECT_CHAIN")

        prob = 1.0 / (1.0 + math.exp(-logit))

        # Incorporate verified threat-intelligence provenance
        for entry in intel_entries:
            if entry.verdict == ThreatIntelVerdict.MALICIOUS:
                prob = max(prob, 0.92)
                indicators.append(f"THREAT_INTEL_MALICIOUS:{entry.source_name}")
            elif entry.verdict == ThreatIntelVerdict.SUSPICIOUS:
                prob = max(prob, 0.60)
                indicators.append(f"THREAT_INTEL_SUSPICIOUS:{entry.source_name}")
            elif entry.verdict == ThreatIntelVerdict.CLEAN and not indicators:
                prob = min(prob, 0.08)
                indicators.append(f"THREAT_INTEL_ALLOWLIST:{entry.source_name}")

        return UrlClassificationScore(
            risk_score=round(min(1.0, max(0.0, prob)), 6),
            indicators=tuple(indicators),
            model_version=self._config.model_version,
        )
