"""Unit tests for baseline fusion, calibration, explanation, and alert lifecycle (AX-106..AX-110)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import pytest

from ai_engine.fusion import (
    AlertManager,
    AlertState,
    BaselineFusionEngine,
    CalibrationConfig,
    EventStatus,
    EventType,
    RecommendedAction,
    RiskLevel,
    load_calibration_config,
)


def _event_dict(
    *,
    event_id: str,
    event_type: str,
    source_module: str,
    status: str,
    risk_score: float | None,
    confidence: float | None,
    event_time_utc: datetime,
    evidence_reference: str,
    correlation_id: str = "corr-fusion",
) -> dict[str, object]:
    return {
        "event_id": event_id,
        "schema_version": "1.0.0",
        "event_type": event_type,
        "source_module": source_module,
        "event_time_utc": event_time_utc,
        "ingest_time_utc": event_time_utc + timedelta(seconds=1),
        "confidence": confidence,
        "risk_score": risk_score,
        "model_version": "unavailable" if status == "MODEL_UNAVAILABLE" else "test-v1",
        "status": status,
        "quality_status": "UNKNOWN" if risk_score is None else "OK",
        "evidence_reference": evidence_reference,
        "privacy_classification": "PSEUDONYMIZED_RISK",
        "correlation_id": correlation_id,
    }


@pytest.mark.unit
def test_calibration_config_validation_and_file_loading(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="strictly increase"):
        CalibrationConfig(medium_threshold=0.7, high_threshold=0.6, critical_threshold=0.9)

    cal_file = tmp_path / "cal.json"
    cal_file.write_text(
        json.dumps(
            {
                "calibration_id": "cal-val-2026",
                "calibration_version": "1.2.0",
                "threshold_source": "held-out-validation-v1",
                "is_placeholder": False,
                "medium_threshold": 0.30,
                "high_threshold": 0.60,
                "critical_threshold": 0.85,
            }
        ),
        encoding="utf-8",
    )
    loaded = load_calibration_config(cal_file)
    assert loaded.calibration_version == "1.2.0"
    assert loaded.threshold_source == "held-out-validation-v1"
    assert loaded.is_placeholder is False


@pytest.mark.unit
def test_insufficient_evidence_when_empty_or_model_unavailable() -> None:
    engine = BaselineFusionEngine()
    t0 = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)

    empty_decision = engine.evaluate("corr-empty", reference_time_utc=t0)
    assert empty_decision.risk_level == RiskLevel.INSUFFICIENT_EVIDENCE
    assert empty_decision.aggregated_risk_score is None
    assert empty_decision.recommended_action == RecommendedAction.COLLECT_MORE_EVIDENCE
    assert "not a GAT" in empty_decision.model_disclaimer

    engine.ingest(
        _event_dict(
            event_id="evt-unavail",
            event_type=EventType.AUDIO_ANTI_SPOOF.value,
            source_module="aasist",
            status=EventStatus.MODEL_UNAVAILABLE.value,
            risk_score=None,
            confidence=None,
            event_time_utc=t0,
            evidence_reference="checkpoint-missing",
            correlation_id="corr-unavail",
        )
    )
    unavail_decision = engine.evaluate("corr-unavail", reference_time_utc=t0)
    assert unavail_decision.risk_level == RiskLevel.INSUFFICIENT_EVIDENCE
    assert unavail_decision.aggregated_risk_score is None
    assert any("UNSCORED_SIGNAL:aasist:MODEL_UNAVAILABLE" in u for u in unavail_decision.uncertainties)


@pytest.mark.unit
def test_high_speaker_match_never_overrides_strong_spoof_warning() -> None:
    engine = BaselineFusionEngine()
    t0 = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)

    engine.ingest(
        _event_dict(
            event_id="evt-spk-match",
            event_type=EventType.SPEAKER_VERIFICATION.value,
            source_module="ecapa_tdnn",
            status=EventStatus.MATCH.value,
            risk_score=0.02,
            confidence=0.96,
            event_time_utc=t0,
            evidence_reference="spk-match-01",
            correlation_id="corr-clone",
        )
    )
    engine.ingest(
        _event_dict(
            event_id="evt-spoof-high",
            event_type=EventType.AUDIO_ANTI_SPOOF.value,
            source_module="aasist",
            status=EventStatus.SPOOF_SUSPECTED.value,
            risk_score=0.91,
            confidence=0.91,
            event_time_utc=t0 + timedelta(seconds=1),
            evidence_reference="aasist-spoof-01",
            correlation_id="corr-clone",
        )
    )

    decision = engine.evaluate("corr-clone", reference_time_utc=t0 + timedelta(seconds=1))
    assert decision.risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL}
    assert decision.aggregated_risk_score is not None
    assert decision.aggregated_risk_score >= 0.91
    assert decision.recommended_action == RecommendedAction.REQUIRE_STEP_UP_AUTH
    assert "anti-spoof safety floor enforced" in decision.explanation_summary
    assert len(decision.contributions) == 2


@pytest.mark.unit
def test_alert_lifecycle_cooldown_escalation_dismissal_and_expiration() -> None:
    engine = BaselineFusionEngine()
    alerts = AlertManager(cooldown_seconds=60.0, expiration_seconds=300.0)
    t0 = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)

    # 1. Medium risk -> NEW alert, notify user
    engine.ingest(
        _event_dict(
            event_id="evt-med",
            event_type=EventType.URL_INSPECTION.value,
            source_module="smart_url_inspector",
            status=EventStatus.SUSPICIOUS.value,
            risk_score=0.50,
            confidence=0.70,
            event_time_utc=t0,
            evidence_reference="url-med",
            correlation_id="corr-alert",
        )
    )
    d_med = engine.evaluate("corr-alert", reference_time_utc=t0)
    t1_res = alerts.process_decision(d_med, now_utc=t0)
    assert t1_res.record.state == AlertState.NEW
    assert t1_res.should_notify_user is True

    # 2. Repeated medium risk inside cooldown -> COOLDOWN_SUPPRESSED
    t2_res = alerts.process_decision(d_med, now_utc=t0 + timedelta(seconds=15))
    assert t2_res.record.state == AlertState.COOLDOWN_SUPPRESSED
    assert t2_res.should_notify_user is False
    assert t2_res.record.suppressed_count == 1

    # 3. User dismisses alert
    dismissed = alerts.dismiss("corr-alert", now_utc=t0 + timedelta(seconds=20))
    assert dismissed is not None and dismissed.state == AlertState.DISMISSED

    # 4. Same severity while dismissed during cooldown stays suppressed
    t3_res = alerts.process_decision(d_med, now_utc=t0 + timedelta(seconds=25))
    assert t3_res.record.state == AlertState.DISMISSED
    assert t3_res.should_notify_user is False

    # 5. Higher severity (CRITICAL) breaks dismissal & cooldown -> ESCALATED
    engine.ingest(
        _event_dict(
            event_id="evt-crit-spoof",
            event_type=EventType.AUDIO_ANTI_SPOOF.value,
            source_module="aasist",
            status=EventStatus.SPOOF_SUSPECTED.value,
            risk_score=0.95,
            confidence=0.95,
            event_time_utc=t0 + timedelta(seconds=30),
            evidence_reference="spoof-crit",
            correlation_id="corr-alert",
        )
    )
    d_crit = engine.evaluate("corr-alert", reference_time_utc=t0 + timedelta(seconds=30))
    assert d_crit.risk_level == RiskLevel.CRITICAL
    t4_res = alerts.process_decision(d_crit, now_utc=t0 + timedelta(seconds=30))
    assert t4_res.record.state == AlertState.ESCALATED
    assert t4_res.should_notify_user is True

    # 6. Stale alert expiration
    expired_keys = alerts.expire_stale(t0 + timedelta(seconds=400))
    assert expired_keys == ["corr-alert"]
    final_rec = alerts.get_alert("corr-alert")
    assert final_rec is not None and final_rec.state == AlertState.EXPIRED
