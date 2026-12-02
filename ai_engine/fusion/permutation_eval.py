"""Permutation stability evaluation harness for baseline risk fusion (AX-109)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import permutations
import math
import random

from ai_engine.fusion.calibration import CalibrationConfig
from ai_engine.fusion.engine import BaselineFusionEngine
from ai_engine.fusion.schemas import RiskLevel, SecurityEvent
from ai_engine.fusion.window import SlidingWindowStore


@dataclass(frozen=True)
class PermutationReport:
    """Quantitative stability report across arrival-order permutations."""

    scenario_name: str
    event_count: int
    total_permutations_tested: int
    classification_agreement_rate: float
    distinct_risk_levels: tuple[RiskLevel, ...]
    min_score: float | None
    max_score: float | None
    max_score_delta: float


def evaluate_order_permutations(
    events: list[SecurityEvent],
    *,
    scenario_name: str,
    correlation_id: str | None = None,
    reference_time_utc: datetime | None = None,
    calibration: CalibrationConfig | None = None,
    window_seconds: float = 300.0,
    max_permutations: int = 120,
    seed: int = 42,
    simulate_arrival_order_ingest_times: bool = True,
) -> PermutationReport:
    """Replay identical events in distinct arrival orders and measure stability."""
    if not events:
        raise ValueError("events list must not be empty.")

    n = len(events)
    if math.factorial(n) <= max_permutations:
        orders: list[tuple[SecurityEvent, ...]] = list(permutations(events))
    else:
        rng = random.Random(seed)
        seen_orders: set[tuple[str, ...]] = set()
        orders = []
        base = list(events)
        attempts = 0
        while len(orders) < max_permutations and attempts < max_permutations * 10:
            attempts += 1
            candidate = list(base)
            rng.shuffle(candidate)
            sig = tuple(ev.event_id for ev in candidate)
            if sig not in seen_orders:
                seen_orders.add(sig)
                orders.append(tuple(candidate))

    eval_ref = reference_time_utc or max(ev.event_time_utc for ev in events)
    anchor_ingest = max(ev.ingest_time_utc for ev in events)

    risk_levels: list[RiskLevel] = []
    scores: list[float] = []

    for order in orders:
        engine = BaselineFusionEngine(
            calibration=calibration,
            window_store=SlidingWindowStore(window_seconds=window_seconds),
        )
        for step_idx, ev in enumerate(order):
            replayed = ev
            if simulate_arrival_order_ingest_times:
                # Assign strictly increasing ingest_time_utc matching arrival position
                replayed = ev.model_copy(
                    update={"ingest_time_utc": anchor_ingest + timedelta(seconds=step_idx)}
                )
            engine.ingest(replayed)

        decision = engine.evaluate(
            correlation_id=correlation_id or events[0].correlation_id,
            reference_time_utc=eval_ref,
        )
        risk_levels.append(decision.risk_level)
        if decision.aggregated_risk_score is not None:
            scores.append(decision.aggregated_risk_score)

    distinct_levels = tuple(sorted(set(risk_levels), key=lambda rl: rl.value))
    majority_count = max(risk_levels.count(level) for level in set(risk_levels))
    agreement_rate = majority_count / len(risk_levels)

    min_score = min(scores) if scores else None
    max_score = max(scores) if scores else None
    max_delta = (max_score - min_score) if (min_score is not None and max_score is not None) else 0.0

    return PermutationReport(
        scenario_name=scenario_name,
        event_count=n,
        total_permutations_tested=len(orders),
        classification_agreement_rate=agreement_rate,
        distinct_risk_levels=distinct_levels,
        min_score=min_score,
        max_score=max_score,
        max_score_delta=max_delta,
    )
