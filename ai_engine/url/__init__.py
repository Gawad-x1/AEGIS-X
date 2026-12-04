"""AEGIS-X URL Intelligence and SSRF-Safe Inspection package (Phase 6: AX-601..AX-609)."""

from ai_engine.url.classifier import UrlClassifierConfig, UrlLexicalClassifier
from ai_engine.url.decision import (
    HybridUrlFusionOutcome,
    HybridUrlRiskDecisionEngine,
    LocalUrlEvidence,
    OnlineUrlEvidence,
    UrlInspectionCache,
)
from ai_engine.url.features import UrlLexicalFeatures, extract_lexical_features
from ai_engine.url.inspector import SmartURLInspector
from ai_engine.url.parser import (
    ParsedUrl,
    UrlParseError,
    UrlParseErrorCode,
    parse_and_canonicalize_url,
)
from ai_engine.url.resolver import (
    HttpHopResponse,
    HttpTransport,
    RedirectHop,
    RedirectResolutionConfig,
    RedirectResolutionResult,
    SafeRedirectResolver,
)
from ai_engine.url.sandbox import (
    BoundedHttpSandbox,
    SandboxInspectionPolicy,
    SandboxInspectionResult,
    StubUnavailableSandbox,
    UrlSandboxInterface,
)
from ai_engine.url.ssrf import DnsResolver, SsrfBlockedError, SsrfBlockReason, SsrfGuard
from ai_engine.url.threat_intel import (
    CompositeThreatIntel,
    LocalThreatFeedAdapter,
    OpenPhishFeedAdapter,
    RemoteTextFeedAdapter,
    ThreatIntelAdapter,
    ThreatIntelEntry,
    ThreatIntelVerdict,
    UrlHausFeedAdapter,
)
from ai_engine.url.ui_policy import LinkUserAction, SafeLinkGateDecision, evaluate_link_open_policy

__all__ = [
    "BoundedHttpSandbox",
    "CompositeThreatIntel",
    "DnsResolver",
    "HttpHopResponse",
    "HttpTransport",
    "HybridUrlFusionOutcome",
    "HybridUrlRiskDecisionEngine",
    "LinkUserAction",
    "LocalThreatFeedAdapter",
    "LocalUrlEvidence",
    "OnlineUrlEvidence",
    "OpenPhishFeedAdapter",
    "UrlInspectionCache",
    "ParsedUrl",
    "RedirectHop",
    "RedirectResolutionConfig",
    "RedirectResolutionResult",
    "RemoteTextFeedAdapter",
    "SafeLinkGateDecision",
    "SafeRedirectResolver",
    "SandboxInspectionPolicy",
    "SandboxInspectionResult",
    "SmartURLInspector",
    "SsrfBlockReason",
    "SsrfBlockedError",
    "SsrfGuard",
    "StubUnavailableSandbox",
    "ThreatIntelAdapter",
    "ThreatIntelEntry",
    "ThreatIntelVerdict",
    "UrlClassifierConfig",
    "UrlHausFeedAdapter",
    "UrlLexicalClassifier",
    "UrlLexicalFeatures",
    "UrlParseError",
    "UrlParseErrorCode",
    "UrlSandboxInterface",
    "evaluate_link_open_policy",
    "extract_lexical_features",
    "parse_and_canonicalize_url",
]
