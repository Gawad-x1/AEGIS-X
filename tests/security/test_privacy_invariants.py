"""Security & privacy invariant tests (AX-008 / AX-101 / AX-108)."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from ai_engine.fusion import (
    BaselineFusionEngine,
    EventIngestionError,
    EventIngestor,
    IngestionErrorCode,
    SecurityEvent,
)


@pytest.mark.security
@pytest.mark.parametrize(
    "forbidden_key",
    [
        "raw_audio",
        "audio_bytes",
        "pcm",
        "embedding",
        "voice_template",
        "otp",
        "otp_code",
        "sms_body",
        "password",
        "private_key",
    ],
)
def test_prohibited_biometric_and_secret_keys_are_blocked(forbidden_key: str) -> None:
    ingestor = EventIngestor()
    payload = {
        "event_id": "evt-sec-1",
        "schema_version": "1.0.0",
        "event_type": "SPEAKER_VERIFICATION",
        "source_module": "ecapa_tdnn",
        "event_time_utc": "2026-11-26T10:00:00Z",
        "ingest_time_utc": "2026-11-26T10:00:01Z",
        "confidence": 0.9,
        "risk_score": 0.1,
        "model_version": "ecapa-v1",
        "status": "MATCH",
        "quality_status": "OK",
        "evidence_reference": "ref-sec-1",
        "privacy_classification": "PSEUDONYMIZED_RISK",
        "attributes": {forbidden_key: "sensitive-payload"},
    }
    with pytest.raises(EventIngestionError) as exc_info:
        ingestor.ingest(payload)
    assert exc_info.value.error_code == IngestionErrorCode.PRIVACY_POLICY_VIOLATION


@pytest.mark.security
def test_sensitive_value_patterns_rejected_in_evidence_and_attributes() -> None:
    with pytest.raises(ValueError, match="Privacy violation"):
        SecurityEvent(
            event_id="evt-sec-2",
            event_type="AUDIO_QUALITY",
            source_module="audio_quality",
            event_time_utc="2026-11-26T10:00:00Z",
            ingest_time_utc="2026-11-26T10:00:01Z",
            confidence=0.8,
            risk_score=0.2,
            model_version="qual-v1",
            status="AVAILABLE",
            quality_status="OK",
            evidence_reference="data:audio/wav;base64,AAAA",
            privacy_classification="INTERNAL_METADATA",
        )

    with pytest.raises(ValueError, match="Privacy violation"):
        SecurityEvent(
            event_id="evt-sec-3",
            event_type="PLATFORM_SECURITY",
            source_module="android_bridge",
            event_time_utc="2026-11-26T10:00:00Z",
            ingest_time_utc="2026-11-26T10:00:01Z",
            confidence=0.8,
            risk_score=0.2,
            model_version="bridge-v1",
            status="AVAILABLE",
            quality_status="NOT_APPLICABLE",
            evidence_reference="ref-ok",
            privacy_classification="INTERNAL_METADATA",
            attributes={"note": "otp=123456"},
        )


@pytest.mark.security
def test_explanations_contain_no_raw_attribute_values() -> None:
    engine = BaselineFusionEngine()
    t0 = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
    engine.ingest(
        {
            "event_id": "evt-safe-exp",
            "schema_version": "1.0.0",
            "event_type": "URL_INSPECTION",
            "source_module": "smart_url_inspector",
            "event_time_utc": t0,
            "ingest_time_utc": t0,
            "confidence": 0.9,
            "risk_score": 0.88,
            "model_version": "url-lex-v1",
            "status": "MALICIOUS",
            "quality_status": "NOT_APPLICABLE",
            "evidence_reference": "url-hash-abc123",
            "privacy_classification": "PSEUDONYMIZED_RISK",
            "correlation_id": "corr-priv",
            "attributes": {"submitted_domain": "example-phish.invalid"},
        }
    )
    decision = engine.evaluate("corr-priv", reference_time_utc=t0)
    assert "example-phish.invalid" not in decision.explanation_summary
    assert "url-hash-abc123" in decision.explanation_summary
