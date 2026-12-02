"""Order-agnostic fusion evaluation and leave-one-out ablation harness (AX-1105 / AX-1106).

NOTE: Controlled timeline scenarios built by `build_synthetic_attack_timelines`
are explicitly tagged `is_synthetic = True` and must never be presented as
real-world field telemetry.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import time

from ai_engine.fusion import (
    BaselineFusionEngine,
    EventIngestor,
    EventType,
    RiskLevel,
    SecurityEvent,
    SlidingWindowStore,
    evaluate_order_permutations,
)


@dataclass(frozen=True)
class SyntheticCrossModalScenario:
    """Explicitly tagged synthetic scenario for permutation & ablation benchmarking."""

    scenario_id: str
    is_synthetic: bool
    expected_high_or_critical: bool
    events: tuple[SecurityEvent, ...]


@dataclass(frozen=True)
class AblationVariantResult:
    """Measured macro-F1, latency, and permutation stability for one configuration."""

    variant_name: str
    is_synthetic_benchmark: bool
    macro_f1: float
    mean_eval_latency_ms: float
    permutation_agreement_rate: float


def _make_event(
    event_id: str,
    event_type: str,
    source_module: str,
    status: str,
    risk_score: float,
    confidence: float,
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
            "model_version": "synthetic-bench-v1",
            "status": status,
            "quality_status": "OK" if event_type != "URL_INSPECTION" else "NOT_APPLICABLE",
            "evidence_reference": f"syn-{event_id}",
            "privacy_classification": "PSEUDONYMIZED_RISK",
            "correlation_id": correlation_id,
        }
    )


def build_synthetic_attack_timelines() -> list[SyntheticCrossModalScenario]:
    """Generate balanced synthetic scenarios (benign, voice-first, URL-first, partial)."""
    return [
        SyntheticCrossModalScenario(
            scenario_id="syn_benign_1",
            is_synthetic=True,
            expected_high_or_critical=False,
            events=(
                _make_event("b1_spk", "SPEAKER_VERIFICATION", "ecapa_tdnn", "MATCH", 0.05, 0.95, 0, "syn_benign_1"),
                _make_event("b1_spf", "AUDIO_ANTI_SPOOF", "aasist", "GENUINE", 0.04, 0.96, 2, "syn_benign_1"),
                _make_event("b1_liv", "CHALLENGE_LIVENESS", "challenge_liveness", "PASSED", 0.05, 0.95, 4, "syn_benign_1"),
                _make_event("b1_url", "URL_INSPECTION", "smart_url_inspector", "BENIGN", 0.05, 0.95, 10, "syn_benign_1"),
            ),
        ),
        SyntheticCrossModalScenario(
            scenario_id="syn_clone_voice_first",
            is_synthetic=True,
            expected_high_or_critical=True,
            events=(
                _make_event("c1_spk", "SPEAKER_VERIFICATION", "ecapa_tdnn", "MATCH", 0.04, 0.95, 0, "syn_clone_voice_first"),
                _make_event("c1_spf", "AUDIO_ANTI_SPOOF", "aasist", "SPOOF_SUSPECTED", 0.91, 0.91, 2, "syn_clone_voice_first"),
                _make_event("c1_liv", "CHALLENGE_LIVENESS", "challenge_liveness", "FAILED", 0.80, 0.85, 5, "syn_clone_voice_first"),
                _make_event("c1_url", "URL_INSPECTION", "smart_url_inspector", "MALICIOUS", 0.90, 0.90, 12, "syn_clone_voice_first"),
            ),
        ),
        SyntheticCrossModalScenario(
            scenario_id="syn_phish_url_first",
            is_synthetic=True,
            expected_high_or_critical=True,
            events=(
                _make_event("p1_url", "URL_INSPECTION", "smart_url_inspector", "MALICIOUS", 0.88, 0.90, 0, "syn_phish_url_first"),
                _make_event("p1_spk", "SPEAKER_VERIFICATION", "ecapa_tdnn", "NON_MATCH", 0.85, 0.88, 15, "syn_phish_url_first"),
                _make_event("p1_spf", "AUDIO_ANTI_SPOOF", "aasist", "SPOOF_SUSPECTED", 0.86, 0.86, 17, "syn_phish_url_first"),
                _make_event("p1_liv", "CHALLENGE_LIVENESS", "challenge_liveness", "FAILED", 0.80, 0.80, 20, "syn_phish_url_first"),
            ),
        ),
        SyntheticCrossModalScenario(
            scenario_id="syn_benign_noisy_url_only",
            is_synthetic=True,
            expected_high_or_critical=False,
            events=(
                _make_event("b2_spk", "SPEAKER_VERIFICATION", "ecapa_tdnn", "MATCH", 0.08, 0.92, 0, "syn_benign_noisy_url_only"),
                _make_event("b2_spf", "AUDIO_ANTI_SPOOF", "aasist", "GENUINE", 0.10, 0.90, 2, "syn_benign_noisy_url_only"),
                _make_event("b2_liv", "CHALLENGE_LIVENESS", "challenge_liveness", "PASSED", 0.10, 0.90, 4, "syn_benign_noisy_url_only"),
                _make_event("b2_url", "URL_INSPECTION", "smart_url_inspector", "BENIGN", 0.12, 0.88, 8, "syn_benign_noisy_url_only"),
            ),
        ),
    ]


def _binary_macro_f1(y_true: list[bool], y_pred: list[bool]) -> float:
    f1s: list[float] = []
    for pos_class in (True, False):
        tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt is pos_class and yp is pos_class)
        fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt is not pos_class and yp is pos_class)
        fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt is pos_class and yp is not pos_class)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2.0 * prec * rec) / (prec + rec) if (prec + rec) > 0 else 0.0
        f1s.append(f1)
    return round(sum(f1s) / 2.0, 6)


def _evaluate_variant(
    scenarios: list[SyntheticCrossModalScenario],
    *,
    variant_name: str,
    included_types: set[EventType] | None = None,
    fixed_voice_before_url_only: bool = False,
) -> AblationVariantResult:
    y_true: list[bool] = []
    y_pred: list[bool] = []
    latencies_ms: list[float] = []
    perm_agreements: list[float] = []

    for sc in scenarios:
        filtered = [
            ev
            for ev in sc.events
            if included_types is None or ev.event_type in included_types
        ]
        if fixed_voice_before_url_only:
            # Simulates a rigid fixed-order detector that drops URL signals if URL arrives before voice
            first_voice_t = min(
                (ev.event_time_utc for ev in filtered if ev.event_type != EventType.URL_INSPECTION),
                default=None,
            )
            if first_voice_t is not None:
                filtered = [
                    ev
                    for ev in filtered
                    if ev.event_type != EventType.URL_INSPECTION
                    or ev.event_time_utc >= first_voice_t
                ]

        engine = BaselineFusionEngine(window_store=SlidingWindowStore(window_seconds=300.0))
        t_start = time.perf_counter()
        for ev in filtered:
            engine.ingest(ev)
        dec = engine.evaluate(correlation_id=sc.scenario_id)
        latencies_ms.append((time.perf_counter() - t_start) * 1000.0)

        y_true.append(sc.expected_high_or_critical)
        y_pred.append(dec.risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL})

        if filtered:
            perm = evaluate_order_permutations(
                filtered,
                scenario_name=f"{variant_name}:{sc.scenario_id}",
                correlation_id=sc.scenario_id,
                max_permutations=24,
            )
            perm_agreements.append(perm.classification_agreement_rate)

    return AblationVariantResult(
        variant_name=variant_name,
        is_synthetic_benchmark=True,
        macro_f1=_binary_macro_f1(y_true, y_pred),
        mean_eval_latency_ms=round(sum(latencies_ms) / max(1, len(latencies_ms)), 4),
        permutation_agreement_rate=round(
            sum(perm_agreements) / max(1, len(perm_agreements)), 6
        ),
    )


def run_fusion_ablation_study(
    *, output_json_path: str | Path | None = None
) -> list[AblationVariantResult]:
    """Run controlled synthetic comparison across single-modality, fixed-order, and ablation variants."""
    scenarios = build_synthetic_attack_timelines()
    variants = [
        _evaluate_variant(scenarios, variant_name="full_order_agnostic_baseline"),
        _evaluate_variant(
            scenarios,
            variant_name="fixed_order_voice_before_url_baseline",
            fixed_voice_before_url_only=True,
        ),
        _evaluate_variant(
            scenarios,
            variant_name="single_modality_speaker_only",
            included_types={EventType.SPEAKER_VERIFICATION},
        ),
        _evaluate_variant(
            scenarios,
            variant_name="single_modality_antispoof_only",
            included_types={EventType.AUDIO_ANTI_SPOOF},
        ),
        _evaluate_variant(
            scenarios,
            variant_name="single_modality_url_only",
            included_types={EventType.URL_INSPECTION},
        ),
        _evaluate_variant(
            scenarios,
            variant_name="ablation_without_speaker",
            included_types={
                EventType.AUDIO_ANTI_SPOOF,
                EventType.CHALLENGE_LIVENESS,
                EventType.URL_INSPECTION,
            },
        ),
        _evaluate_variant(
            scenarios,
            variant_name="ablation_without_antispoof",
            included_types={
                EventType.SPEAKER_VERIFICATION,
                EventType.CHALLENGE_LIVENESS,
                EventType.URL_INSPECTION,
            },
        ),
        _evaluate_variant(
            scenarios,
            variant_name="ablation_without_url",
            included_types={
                EventType.SPEAKER_VERIFICATION,
                EventType.AUDIO_ANTI_SPOOF,
                EventType.CHALLENGE_LIVENESS,
            },
        ),
    ]

    if output_json_path is not None:
        out_path = Path(output_json_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(
                {
                    "benchmark_type": "SYNTHETIC_CONTROLLED_SCENARIO",
                    "results": [asdict(v) for v in variants],
                },
                indent=2,
                sort_keys=True,
            ),
            encoding="utf-8",
        )

    return variants
