"""Order-agnostic permutation stability tests for baseline fusion (AX-109)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from ai_engine.fusion import (
    BaselineFusionEngine,
    EventIngestor,
    RiskLevel,
    SecurityEvent,
    SlidingWindowStore,
    evaluate_order_permutations,
)


def _ev(
    event_id: str,
    event_type: str,
    source_module: str,
    status: str,
    risk_score: float | None,
    confidence: float | None,
    offset_sec: int,
    correlation_id: str,
) -> SecurityEvent:
    base = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
    t_ev = base + timedelta(seconds=offset_sec)
    return EventIngestor().ingest(
        {
            "event_id": event_id,
            "schema_version": "1.0.0",
            "event_type": event_type,
            "source_module": source_module,
            "event_time_utc": t_ev,
            "ingest_time_utc": t_ev + timedelta(seconds=1),
            "confidence": confidence,
            "risk_score": risk_score,
            "model_version": "unavailable" if risk_score is None else "v1",
            "status": status,
            "quality_status": "UNKNOWN" if risk_score is None else "OK",
            "evidence_reference": f"ref-{event_id}",
            "privacy_classification": "PSEUDONYMIZED_RISK",
            "correlation_id": correlation_id,
        }
    )


@pytest.mark.permutation
def test_voice_first_vs_url_first_all_permutations_are_strictly_invariant() -> None:
    events = [
        _ev("e1", "SPEAKER_VERIFICATION", "ecapa_tdnn", "MATCH", 0.05, 0.94, 0, "corr-perm-1"),
        _ev("e2", "AUDIO_ANTI_SPOOF", "aasist", "SPOOF_SUSPECTED", 0.89, 0.91, 4, "corr-perm-1"),
        _ev("e3", "CHALLENGE_LIVENESS", "challenge_asr", "FAILED", 0.80, 0.85, 8, "corr-perm-1"),
        _ev("e4", "URL_INSPECTION", "smart_url_inspector", "MALICIOUS", 0.92, 0.90, 15, "corr-perm-1"),
    ]

    report = evaluate_order_permutations(
        events,
        scenario_name="cross_modal_spoof_plus_phishing",
        correlation_id="corr-perm-1",
    )

    assert report.total_permutations_tested == 24
    assert report.classification_agreement_rate == pytest.approx(1.0)
    assert report.max_score_delta == pytest.approx(0.0)
    assert report.distinct_risk_levels == (RiskLevel.CRITICAL,)


@pytest.mark.permutation
def test_benign_and_partial_modality_permutations_remain_invariant() -> None:
    benign_events = [
        _ev("b1", "SPEAKER_VERIFICATION", "ecapa_tdnn", "MATCH", 0.04, 0.95, 0, "corr-benign"),
        _ev("b2", "AUDIO_ANTI_SPOOF", "aasist", "GENUINE", 0.06, 0.92, 5, "corr-benign"),
        _ev("b3", "URL_INSPECTION", "smart_url_inspector", "BENIGN", 0.05, 0.93, 20, "corr-benign"),
    ]
    benign_report = evaluate_order_permutations(
        benign_events,
        scenario_name="all_benign",
        correlation_id="corr-benign",
    )
    assert benign_report.total_permutations_tested == 6
    assert benign_report.classification_agreement_rate == pytest.approx(1.0)
    assert benign_report.max_score_delta == pytest.approx(0.0)
    assert benign_report.distinct_risk_levels == (RiskLevel.LOW,)

    partial_events = [
        _ev("p1", "URL_INSPECTION", "smart_url_inspector", "SUSPICIOUS", 0.55, 0.78, 0, "corr-part"),
        _ev("p2", "AUDIO_ANTI_SPOOF", "aasist", "MODEL_UNAVAILABLE", None, None, 10, "corr-part"),
        _ev("p3", "PLATFORM_SECURITY", "android_bridge", "LIMITED", 0.25, 0.80, 12, "corr-part"),
    ]
    partial_report = evaluate_order_permutations(
        partial_events,
        scenario_name="partial_with_unavailable_model",
        correlation_id="corr-part",
    )
    assert partial_report.classification_agreement_rate == pytest.approx(1.0)
    assert partial_report.max_score_delta == pytest.approx(0.0)


@pytest.mark.permutation
def test_out_of_window_arrival_legitimately_changes_result_boundary() -> None:
    """Documents honest limitation: events outside window+grace cannot correlate."""
    t_old = _ev("old1", "AUDIO_ANTI_SPOOF", "aasist", "SPOOF_SUSPECTED", 0.90, 0.90, 0, "corr-bound")
    t_new = _ev("new1", "URL_INSPECTION", "smart_url_inspector", "MALICIOUS", 0.90, 0.90, 400, "corr-bound")

    # Order A: old arrives first, then new (400s later > 300s window) -> old expires at evaluation
    eng_a = BaselineFusionEngine(
        window_store=SlidingWindowStore(window_seconds=300.0, late_arrival_grace_seconds=30.0)
    )
    eng_a.ingest(t_old)
    eng_a.ingest(t_new)
    dec_a = eng_a.evaluate("corr-bound", reference_time_utc=t_new.event_time_utc)

    # Order B: new arrives first, then old arrives outside window+grace -> old rejected as expired late
    eng_b = BaselineFusionEngine(
        window_store=SlidingWindowStore(window_seconds=300.0, late_arrival_grace_seconds=30.0)
    )
    eng_b.ingest(t_new)
    res_old = eng_b.ingest(t_old)
    assert res_old.accepted is False
    dec_b = eng_b.evaluate("corr-bound", reference_time_utc=t_new.event_time_utc)

    assert dec_a.risk_level == dec_b.risk_level
    assert dec_a.event_ids_used == dec_b.event_ids_used == ["new1"]
