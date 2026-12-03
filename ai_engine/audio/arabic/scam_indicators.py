"""Explainable, conservative Arabic, Egyptian Arabic, and mixed EN/AR scam-language indicators (Phase 3)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
import re
import uuid

from ai_engine.audio.liveness.matcher import normalize_challenge_text
from ai_engine.fusion.schemas import (
    EventStatus,
    EventType,
    PrivacyClassification,
    QualityStatus,
    SecurityEvent,
)

_DIGIT_SEQUENCE_RE = re.compile(r"\b\d{4,16}\b")


class ScamIndicatorSeverity(StrEnum):
    NONE = "NONE"
    LOW_CONTEXT = "LOW_CONTEXT"
    SUSPICIOUS = "SUSPICIOUS"
    HIGH_INDICATOR = "HIGH_INDICATOR"


@dataclass(frozen=True)
class ScamLinguisticHit:
    category: str
    pattern_id: str
    weight: float
    explanation: str
    redacted_excerpt: str


@dataclass(frozen=True)
class ScamLinguisticReport:
    severity: ScamIndicatorSeverity
    status: EventStatus
    risk_score: float
    language_profile: str
    indicators: tuple[ScamLinguisticHit, ...]
    disclaimer: str
    summary: str


@dataclass(frozen=True)
class _ContextualRule:
    category: str
    pattern_id: str
    regex: re.Pattern[str]
    weight: float
    explanation: str


def _redact_numbers(text: str) -> str:
    return _DIGIT_SEQUENCE_RE.sub("[REDACTED_NUM]", text)


def _detect_language_profile(raw_text: str) -> str:
    has_ar = bool(re.search(r"[\u0600-\u06FF]", raw_text))
    has_en = bool(re.search(r"[A-Za-z]", raw_text))
    if has_ar and has_en:
        return "mixed_ar_en"
    if has_ar:
        return "ar"
    if has_en:
        return "en"
    return "unknown"


# Context-aware rules: single isolated nouns ("بنك", "فلوس", "OTP") alone NEVER match these rules.
_RULES: tuple[_ContextualRule, ...] = (
    _ContextualRule(
        category="URGENT_MONEY_TRANSFER",
        pattern_id="ar_en_transfer_imperative",
        regex=re.compile(
            r"(?:حوللي|حولي|حول|ابعتلي|ابعت|ادفعلي|ادفع|احول|transfer|send|wire)\s+(?:\w+\s+){0,4}"
            r"(?:فلوس|مبلغ|انستاباي|فودافون\s*كاش|الحساب|فورا|حالا|دلوقتي|instapay|vodafone\s*cash|money|immediately|now)",
            re.IGNORECASE,
        ),
        weight=0.45,
        explanation="Requests an immediate money or wallet transfer action.",
    ),
    _ContextualRule(
        category="OTP_SOLICITATION",
        pattern_id="ar_en_otp_request",
        regex=re.compile(
            r"(?:ابعتلي|ابعتهولي|ابعته|ابعت|قوليلي|قولي|اديني|اقرالي|اقرا|شاركني|شارك|اعطيني|send|read|share|give)\s+(?:\w+\s+){0,4}"
            r"(?:كود\s*(?:التفعيل|التحقق|الامان|التاكيد)|الرمز\s*(?:المؤقت|السري)|الرساله|otp|verification\s*code|one\s*time)",
            re.IGNORECASE,
        ),
        weight=0.55,
        explanation="Solicits a one-time verification code or SMS confirmation code.",
    ),
    _ContextualRule(
        category="PASSWORD_PIN_REQUEST",
        pattern_id="ar_en_secret_request",
        regex=re.compile(
            r"(?:ابعتلي|ابعت|قولي|اكتبلي|اكتب|اديني|ادخل|دخل|share|tell|enter|give)\s+(?:\w+\s+){0,4}"
            r"(?:الباسورد|كلمه\s*(?:السر|المرور)|الرقم\s*السري|بن\s*كود|cvv|pin|password|passcode)",
            re.IGNORECASE,
        ),
        weight=0.55,
        explanation="Solicits a password, PIN, or card security code.",
    ),
    _ContextualRule(
        category="ACCOUNT_VERIFICATION_LURE",
        pattern_id="ar_en_account_suspension_lure",
        regex=re.compile(
            r"(?:حسابك\s*(?:هيتقفل|اتوقف|اتجمد|هيتوقف)|ايقاف\s*(?:الحساب|البطاقه|الكارت)|تحديث\s*بيانات\s*(?:البنك|الحساب)|"
            r"account\s*(?:will\s*be\s*)?(?:suspended|frozen|blocked)|verify\s*your\s*(?:bank|account)\s*(?:now|immediately))",
            re.IGNORECASE,
        ),
        weight=0.45,
        explanation="Claims imminent bank/account suspension requiring urgent verification.",
    ),
    _ContextualRule(
        category="AUTHORITY_IMPERSONATION",
        pattern_id="ar_en_authority_claim",
        regex=re.compile(
            r"(?:معاك|بكلمك\s*من|انا\s*من)\s+(?:\w+\s+){0,3}"
            r"(?:خدمه\s*عملاء\s*(?:البنك|فودافون|اورنج|اتصالات)|البنك\s*المركزي|موظف\s*البنك|امن\s*الحسابات|دعم\s*فني)|"
            r"(?:calling\s*from\s*(?:the\s*)?(?:bank|fraud\s*department|central\s*bank|security\s*team))",
            re.IGNORECASE,
        ),
        weight=0.35,
        explanation="Claims bank, central bank, telecom, or fraud-team authority during request.",
    ),
    _ContextualRule(
        category="REMOTE_ACCESS_PRESSURE",
        pattern_id="ar_en_remote_rat_lure",
        regex=re.compile(
            r"(?:نزل|حمل|ثبت|افتح|شارك|install|download|open)\s+(?:\w+\s+){0,4}"
            r"(?:anydesk|teamviewer|انيديسك|تيم\s*فيور|تطبيق\s*الدعم|مشاركه\s*الشاشه|screen\s*share|remote\s*(?:support|access))",
            re.IGNORECASE,
        ),
        weight=0.55,
        explanation="Pressures user to install remote-control or screen-sharing software.",
    ),
    _ContextualRule(
        category="DISABLE_SECURITY_CONTROLS",
        pattern_id="ar_en_disable_protection",
        regex=re.compile(
            r"(?:اقفل|وقف|عطل|الغي|تخطي|disable|turn\s*off|bypass)\s+(?:\w+\s+){0,3}"
            r"(?:الحمايه|التنبيه|التحقق|الامان|antivirus|protection|alerts|security)",
            re.IGNORECASE,
        ),
        weight=0.50,
        explanation="Asks user to disable security warnings or verification controls.",
    ),
    _ContextualRule(
        category="THREAT_OR_ARTIFICIAL_URGENCY",
        pattern_id="ar_en_threat_urgency",
        regex=re.compile(
            r"(?:اخر\s*فرصه|هيتعملك\s*محضر|مساءله\s*قانونيه|قبل\s*ما\s*(?:يروح|يتقفل)|خلال\s*(?:دقايق|دقيقتين)|"
            r"final\s*warning|legal\s*action|within\s*\d+\s*minutes)",
            re.IGNORECASE,
        ),
        weight=0.35,
        explanation="Applies artificial time pressure or legal/account threat.",
    ),
)


class ArabicScamIndicatorAnalyzer:
    """Conservative linguistic fraud-indicator analyzer for EN, MSA, and Egyptian Arabic."""

    DISCLAIMER = (
        "Linguistic analysis provides contextual fraud risk indicators only, "
        "not definitive proof of malicious intent."
    )

    def analyze(self, transcript: str | None) -> ScamLinguisticReport:
        if not transcript or not transcript.strip():
            return ScamLinguisticReport(
                severity=ScamIndicatorSeverity.NONE,
                status=EventStatus.AVAILABLE,
                risk_score=0.0,
                language_profile="empty",
                indicators=(),
                disclaimer=self.DISCLAIMER,
                summary="No transcript text provided; zero linguistic indicators detected.",
            )

        lang_profile = _detect_language_profile(transcript)
        norm = normalize_challenge_text(transcript)
        hits: list[ScamLinguisticHit] = []

        for rule in _RULES:
            match = rule.regex.search(norm)
            if match:
                raw_span = match.group(0)
                redacted = _redact_numbers(raw_span)[:80]
                hits.append(
                    ScamLinguisticHit(
                        category=rule.category,
                        pattern_id=rule.pattern_id,
                        weight=rule.weight,
                        explanation=rule.explanation,
                        redacted_excerpt=redacted,
                    )
                )

        if not hits:
            return ScamLinguisticReport(
                severity=ScamIndicatorSeverity.NONE,
                status=EventStatus.AVAILABLE,
                risk_score=0.0,
                language_profile=lang_profile,
                indicators=(),
                disclaimer=self.DISCLAIMER,
                summary="No contextual vishing/scam request patterns matched.",
            )

        # Conservative aggregation: single authority/urgency mention stays LOW_CONTEXT (<0.45);
        # direct solicitation or multi-category co-occurrence raises SUSPICIOUS / HIGH_INDICATOR capped <= 0.85.
        unique_cats = {h.category for h in hits}
        max_w = max(h.weight for h in hits)
        raw_score = max_w + 0.15 * max(0, len(unique_cats) - 1)
        bounded_score = round(min(0.85, raw_score), 6)

        if len(unique_cats) >= 2 and bounded_score >= 0.65:
            sev = ScamIndicatorSeverity.HIGH_INDICATOR
            ev_status = EventStatus.SUSPICIOUS
        elif bounded_score >= 0.45:
            sev = ScamIndicatorSeverity.SUSPICIOUS
            ev_status = EventStatus.SUSPICIOUS
        else:
            sev = ScamIndicatorSeverity.LOW_CONTEXT
            ev_status = EventStatus.AVAILABLE

        cat_list = ", ".join(sorted(unique_cats))
        return ScamLinguisticReport(
            severity=sev,
            status=ev_status,
            risk_score=bounded_score,
            language_profile=lang_profile,
            indicators=tuple(hits),
            disclaimer=self.DISCLAIMER,
            summary=f"Detected {len(hits)} contextual indicator(s) [{cat_list}]; {self.DISCLAIMER}",
        )

    def to_security_event(
        self,
        report: ScamLinguisticReport,
        *,
        correlation_id: str | None = None,
        event_time_utc: datetime | None = None,
        evidence_reference: str | None = None,
    ) -> SecurityEvent:
        """Emit privacy-safe canonical event without storing raw sensitive transcript."""
        ts = (event_time_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now = datetime.now(timezone.utc)
        categories = sorted({h.category for h in report.indicators})
        safe_ref = evidence_reference or (
            f"scam-lang:{report.severity.value}:{'+'.join(categories) if categories else 'none'}"
        )
        return SecurityEvent(
            event_id=f"scamlang-{uuid.uuid4().hex[:12]}",
            event_type=EventType.SYSTEM_DIAGNOSTIC,
            source_module="arabic_scam_indicator_analyzer",
            event_time_utc=ts,
            ingest_time_utc=now,
            confidence=min(0.90, max(0.35, report.risk_score + 0.2)) if report.indicators else 1.0,
            risk_score=report.risk_score,
            model_version="arabic-scam-rules-v1",
            status=report.status,
            quality_status=QualityStatus.NOT_APPLICABLE,
            evidence_reference=safe_ref[:256],
            privacy_classification=PrivacyClassification.SENSITIVE_REDACTED,
            correlation_id=correlation_id,
            attributes={
                "sub_event": "SCAM_LANGUAGE_INDICATOR",
                "severity": report.severity.value,
                "language_profile": report.language_profile,
                "indicator_categories": categories,
                "indicator_count": len(report.indicators),
            },
        )
