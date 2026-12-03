"""Order-agnostic interpretable baseline risk fusion engine (AX-106)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from typing import Any

from ai_engine.explainability.explainer import ExplanationEngine
from ai_engine.fusion.calibration import CalibrationConfig
from ai_engine.fusion.ingestion import EventIngestor
from ai_engine.fusion.normalizer import EventNormalizer, NormalizedEvent
from ai_engine.fusion.schemas import (
    SCHEMA_VERSION,
    EventStatus,
    EventType,
    FusionDecision,
    RiskLevel,
    SecurityEvent,
)
from ai_engine.fusion.window import (
    SlidingWindowStore,
    WindowEntry,
    WindowInsertionResult,
    WindowInsertionStatus,
)

BASELINE_MODEL_DISCLAIMER = (
    "Interpretable, order-agnostic deterministic baseline fusion (weighted risk "
    "aggregation with safety floor and calibrated thresholds); not a GAT or ML model."
)

_AUDIO_FAMILY: frozenset[EventType] = frozenset(
    {
        EventType.SPEAKER_VERIFICATION,
        EventType.AUDIO_ANTI_SPOOF,
        EventType.CHALLENGE_LIVENESS,
    }
)


@dataclass(frozen=True)
class EngineIngestResult:
    """Result returned after ingesting, normalizing, and storing an event."""

    normalized: NormalizedEvent
    window_result: WindowInsertionResult

    @property
    def accepted(self) -> bool:
        return self.window_result.status in {
            WindowInsertionStatus.ACCEPTED,
            WindowInsertionStatus.ACCEPTED_LATE,
        }


class BaselineFusionEngine:
    """Deterministic, arrival-order-invariant baseline cross-modal risk engine."""

    def __init__(
        self,
        *,
        calibration: CalibrationConfig | None = None,
        window_store: SlidingWindowStore | None = None,
        ingestor: EventIngestor | None = None,
        normalizer: EventNormalizer | None = None,
        explainer: ExplanationEngine | None = None,
    ) -> None:
        self._calibration = calibration or CalibrationConfig()
        self._window_store = window_store or SlidingWindowStore()
        self._ingestor = ingestor or EventIngestor()
        self._normalizer = normalizer or EventNormalizer()
        self._explainer = explainer or ExplanationEngine()

    @property
    def calibration(self) -> CalibrationConfig:
        return self._calibration

    @property
    def window_store(self) -> SlidingWindowStore:
        return self._window_store

    def ingest(
        self,
        payload: SecurityEvent | dict[str, Any] | str,
        *,
        default_ingest_time_utc: datetime | None = None,
    ) -> EngineIngestResult:
        """Validate, normalize, deduplicate, and insert an event into the window."""
        parsed = self._ingestor.ingest(
            payload, default_ingest_time_utc=default_ingest_time_utc
        )
        normalized = self._normalizer.normalize(parsed)
        window_result = self._window_store.insert(normalized)
        return EngineIngestResult(normalized=normalized, window_result=window_result)

    def evaluate(
        self,
        correlation_id: str | None = None,
        *,
        reference_time_utc: datetime | None = None,
    ) -> FusionDecision:
        """Aggregate active window events deterministically without order assumptions."""
        entries = self._window_store.get_active_entries(
            correlation_id, reference_time_utc=reference_time_utc
        )
        window_start, window_end = self._window_store.get_window_bounds(
            correlation_id, reference_time_utc=reference_time_utc
        )
        evaluated_at = (
            reference_time_utc.astimezone(timezone.utc)
            if reference_time_utc is not None
            else window_end
        )

        selected_scored, unscored_events, clock_skew_ids, late_ids = (
            self._select_canonical_signals(entries)
        )

        weights_by_id: dict[str, float] = {}
        weighted_sum = 0.0
        total_weight = 0.0
        calibrated_scored: list[SecurityEvent] = []
        extra_uncertainties: list[str] = []

        for event in selected_scored:
            effective_event, damped_note = self._calibrate_event_risk(event)
            if damped_note is not None:
                extra_uncertainties.append(damped_note)
            calibrated_scored.append(effective_event)
            weight = self._calibration.modality_weights.get(effective_event.event_type, 0.0)
            weights_by_id[effective_event.event_id] = weight
            if effective_event.risk_score is not None and weight > 0.0:
                weighted_sum += effective_event.risk_score * weight
                total_weight += weight

        selected_scored = calibrated_scored

        if total_weight <= 0.0 or not selected_scored:
            explanation = self._explainer.build_explanation(
                selected_events=[],
                unscored_events=unscored_events,
                weights_by_event_id=weights_by_id,
                risk_level=RiskLevel.INSUFFICIENT_EVIDENCE,
                aggregated_risk_score=None,
                clock_skew_event_ids=clock_skew_ids,
                late_event_ids=late_ids,
                spoof_override_applied=False,
                cross_modal_boost_applied=False,
            )
            return FusionDecision(
                decision_id=self._build_decision_id(
                    correlation_id, window_end, [e.event_id for e in unscored_events]
                ),
                schema_version=SCHEMA_VERSION,
                correlation_id=correlation_id,
                evaluated_at_utc=evaluated_at,
                window_start_utc=window_start,
                window_end_utc=window_end,
                risk_level=RiskLevel.INSUFFICIENT_EVIDENCE,
                aggregated_risk_score=None,
                calibration_version=self._calibration.calibration_version,
                threshold_source=self._calibration.threshold_source,
                model_disclaimer=BASELINE_MODEL_DISCLAIMER,
                recommended_action=explanation.recommended_action,
                contributions=explanation.contributions,
                uncertainties=explanation.uncertainties,
                explanation_summary=explanation.explanation_summary,
                event_ids_used=[e.event_id for e in unscored_events],
            )

        base_score = weighted_sum / total_weight

        # Symmetric cross-modal interaction boost (Audio family + URL family both suspicious)
        audio_triggered = any(
            e.event_type in _AUDIO_FAMILY
            and e.risk_score is not None
            and e.risk_score >= self._calibration.cross_modal_trigger
            for e in selected_scored
        )
        url_triggered = any(
            e.event_type == EventType.URL_INSPECTION
            and e.risk_score is not None
            and e.risk_score >= self._calibration.cross_modal_trigger
            for e in selected_scored
        )
        cross_modal_boost_applied = audio_triggered and url_triggered
        if cross_modal_boost_applied:
            base_score += self._calibration.cross_modal_boost

        # Safety invariant: high speaker similarity must NEVER mask a strong spoof signal.
        spoof_scores = [
            e.risk_score
            for e in selected_scored
            if e.event_type == EventType.AUDIO_ANTI_SPOOF
            and e.status == EventStatus.SPOOF_SUSPECTED
            and e.risk_score is not None
            and e.risk_score >= self._calibration.spoof_hard_floor
        ]
        spoof_override_applied = False
        if spoof_scores:
            strongest_spoof = max(spoof_scores)
            floored = max(self._calibration.high_threshold, strongest_spoof)
            if floored > base_score:
                base_score = floored
                spoof_override_applied = True

        aggregated_score = round(min(1.0, max(0.0, base_score)), 6)
        risk_level = self._classify_score(aggregated_score)

        explanation = self._explainer.build_explanation(
            selected_events=selected_scored,
            unscored_events=unscored_events,
            weights_by_event_id=weights_by_id,
            risk_level=risk_level,
            aggregated_risk_score=aggregated_score,
            clock_skew_event_ids=clock_skew_ids,
            late_event_ids=late_ids,
            spoof_override_applied=spoof_override_applied,
            cross_modal_boost_applied=cross_modal_boost_applied,
        )

        used_ids = sorted(e.event_id for e in (selected_scored + unscored_events))
        combined_uncertainties = tuple(
            dict.fromkeys([*explanation.uncertainties, *extra_uncertainties])
        )
        return FusionDecision(
            decision_id=self._build_decision_id(correlation_id, window_end, used_ids),
            schema_version=SCHEMA_VERSION,
            correlation_id=correlation_id,
            evaluated_at_utc=evaluated_at,
            window_start_utc=window_start,
            window_end_utc=window_end,
            risk_level=risk_level,
            aggregated_risk_score=aggregated_score,
            calibration_version=self._calibration.calibration_version,
            threshold_source=self._calibration.threshold_source,
            model_disclaimer=BASELINE_MODEL_DISCLAIMER,
            recommended_action=explanation.recommended_action,
            contributions=explanation.contributions,
            uncertainties=combined_uncertainties,
            explanation_summary=explanation.explanation_summary,
            event_ids_used=used_ids,
        )

    @staticmethod
    def _calibrate_event_risk(event: SecurityEvent) -> tuple[SecurityEvent, str | None]:
        """Prevent unverified UNKNOWN URLs from inflating fusion risk via raw classifier logits."""
        if (
            event.event_type != EventType.URL_INSPECTION
            or event.status != EventStatus.UNKNOWN
            or event.risk_score is None
        ):
            return event, None

        raw = event.risk_score
        attrs = event.attributes
        indicators = attrs.get("indicators")
        ind_count = attrs.get("indicator_count")
        has_structural_anomalies = (
            (isinstance(indicators, list) and len(indicators) > 0)
            or (isinstance(ind_count, (int, float)) and ind_count > 0)
        )
        # No structural anomalies + unverified => cap strictly in LOW band [0, 0.30];
        # with structural anomalies + unverified => allow cautious MEDIUM warning up to 0.59, never HIGH/CRITICAL.
        cap = 0.59 if has_structural_anomalies else 0.30
        if raw <= cap:
            return event, None
        calibrated = round(cap, 6)
        return (
            event.model_copy(update={"risk_score": calibrated}),
            f"UNKNOWN_URL_RISK_CAPPED:{event.event_id}:raw={raw:.3f}->cal={calibrated:.3f}",
        )

    def _classify_score(self, score: float) -> RiskLevel:
        if score >= self._calibration.critical_threshold:
            return RiskLevel.CRITICAL
        if score >= self._calibration.high_threshold:
            return RiskLevel.HIGH
        if score >= self._calibration.medium_threshold:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW

    @staticmethod
    def _select_canonical_signals(
        entries: tuple[WindowEntry, ...],
    ) -> tuple[list[SecurityEvent], list[SecurityEvent], set[str], set[str]]:
        """Collapse per-(source_module, event_type) canonically without arrival-order bias."""
        by_channel_scored: dict[tuple[str, EventType], SecurityEvent] = {}
        unscored_by_channel: dict[tuple[str, EventType], SecurityEvent] = {}
        clock_skew_ids: set[str] = set()
        late_ids: set[str] = set()

        for entry in entries:
            ev = entry.normalized.event
            if entry.normalized.clock_skew_detected:
                clock_skew_ids.add(ev.event_id)
            if entry.is_late:
                late_ids.add(ev.event_id)

            channel = (ev.source_module, ev.event_type)
            if ev.risk_score is None:
                prev_unscored = unscored_by_channel.get(channel)
                if prev_unscored is None or (ev.event_time_utc, ev.event_id) > (
                    prev_unscored.event_time_utc,
                    prev_unscored.event_id,
                ):
                    unscored_by_channel[channel] = ev
                continue

            prev = by_channel_scored.get(channel)
            if prev is None:
                by_channel_scored[channel] = ev
            else:
                prev_risk = prev.risk_score if prev.risk_score is not None else -1.0
                # Commutative & associative max-risk selection with deterministic tie-break
                if (ev.risk_score, ev.event_time_utc, ev.event_id) > (
                    prev_risk,
                    prev.event_time_utc,
                    prev.event_id,
                ):
                    by_channel_scored[channel] = ev

        selected_scored = sorted(
            by_channel_scored.values(),
            key=lambda e: (e.event_type.value, e.source_module, e.event_id),
        )
        # Keep unscored signals only for channels that do not already have a valid scored signal
        unscored_events = sorted(
            (
                ev
                for channel, ev in unscored_by_channel.items()
                if channel not in by_channel_scored
            ),
            key=lambda e: (e.event_type.value, e.source_module, e.event_id),
        )
        return selected_scored, unscored_events, clock_skew_ids, late_ids

    def _build_decision_id(
        self,
        correlation_id: str | None,
        window_end: datetime,
        event_ids: list[str],
    ) -> str:
        raw = (
            f"{correlation_id or '__global__'}|"
            f"{window_end.isoformat()}|"
            f"{','.join(sorted(event_ids))}|"
            f"{self._calibration.calibration_version}"
        )
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
        return f"dec-{digest}"
