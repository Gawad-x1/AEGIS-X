"""Human-readable, privacy-safe explanation generator for AEGIS-X (AX-108)."""

from __future__ import annotations

from dataclasses import dataclass

from ai_engine.fusion.schemas import (
    EventStatus,
    EventType,
    RecommendedAction,
    RiskLevel,
    SecurityEvent,
    SignalContribution,
)


@dataclass(frozen=True)
class ExplanationOutput:
    """Structured explanation bundle attached to every FusionDecision."""

    contributions: list[SignalContribution]
    uncertainties: list[str]
    recommended_action: RecommendedAction
    explanation_summary: str


class ExplanationEngine:
    """Builds evidence-backed, privacy-safe explanations for risk decisions."""

    _CORE_MODALITIES: tuple[EventType, ...] = (
        EventType.SPEAKER_VERIFICATION,
        EventType.AUDIO_ANTI_SPOOF,
        EventType.CHALLENGE_LIVENESS,
        EventType.URL_INSPECTION,
    )

    def build_explanation(
        self,
        *,
        selected_events: list[SecurityEvent],
        unscored_events: list[SecurityEvent],
        weights_by_event_id: dict[str, float],
        risk_level: RiskLevel,
        aggregated_risk_score: float | None,
        clock_skew_event_ids: set[str],
        late_event_ids: set[str],
        spoof_override_applied: bool,
        cross_modal_boost_applied: bool,
    ) -> ExplanationOutput:
        contributions: list[SignalContribution] = []
        present_modalities: set[EventType] = set()

        ordered_events = sorted(
            selected_events + unscored_events,
            key=lambda e: (e.event_type.value, e.source_module, e.event_id),
        )

        for event in ordered_events:
            present_modalities.add(event.event_type)
            contributions.append(
                SignalContribution(
                    event_id=event.event_id,
                    event_type=event.event_type,
                    source_module=event.source_module,
                    status=event.status,
                    risk_score=event.risk_score,
                    weight_applied=weights_by_event_id.get(event.event_id, 0.0),
                    evidence_reference=event.evidence_reference,
                )
            )

        uncertainties: list[str] = []
        for modality in self._CORE_MODALITIES:
            if modality not in present_modalities:
                uncertainties.append(f"MISSING_MODALITY:{modality.value}")

        for event in unscored_events:
            uncertainties.append(f"UNSCORED_SIGNAL:{event.source_module}:{event.status.value}")

        if clock_skew_event_ids:
            uncertainties.append(
                f"CLOCK_SKEW_DETECTED:{','.join(sorted(clock_skew_event_ids))}"
            )
        if late_event_ids:
            uncertainties.append(f"LATE_ARRIVAL_INCLUDED:{','.join(sorted(late_event_ids))}")

        recommended_action = self._determine_recommended_action(
            risk_level=risk_level,
            selected_events=selected_events,
        )

        summary = self._render_summary(
            risk_level=risk_level,
            aggregated_risk_score=aggregated_risk_score,
            selected_events=selected_events,
            unscored_events=unscored_events,
            uncertainties=uncertainties,
            spoof_override_applied=spoof_override_applied,
            cross_modal_boost_applied=cross_modal_boost_applied,
        )

        return ExplanationOutput(
            contributions=contributions,
            uncertainties=uncertainties,
            recommended_action=recommended_action,
            explanation_summary=summary,
        )

    @staticmethod
    def _determine_recommended_action(
        *,
        risk_level: RiskLevel,
        selected_events: list[SecurityEvent],
    ) -> RecommendedAction:
        if risk_level == RiskLevel.INSUFFICIENT_EVIDENCE:
            return RecommendedAction.COLLECT_MORE_EVIDENCE

        has_bad_url = any(
            e.event_type == EventType.URL_INSPECTION
            and e.status in {EventStatus.MALICIOUS, EventStatus.SUSPICIOUS, EventStatus.BLOCKED}
            for e in selected_events
        )
        has_spoof = any(
            e.event_type == EventType.AUDIO_ANTI_SPOOF
            and e.status == EventStatus.SPOOF_SUSPECTED
            for e in selected_events
        )

        if risk_level == RiskLevel.CRITICAL:
            if has_bad_url and not has_spoof:
                return RecommendedAction.BLOCK_LINK_UNTIL_CONFIRMED
            return RecommendedAction.REQUIRE_STEP_UP_AUTH
        if risk_level == RiskLevel.HIGH:
            if has_bad_url and not has_spoof:
                return RecommendedAction.BLOCK_LINK_UNTIL_CONFIRMED
            return RecommendedAction.REQUIRE_STEP_UP_AUTH
        if risk_level == RiskLevel.MEDIUM:
            return RecommendedAction.REQUIRE_CHALLENGE
        return RecommendedAction.NONE

    @staticmethod
    def _render_summary(
        *,
        risk_level: RiskLevel,
        aggregated_risk_score: float | None,
        selected_events: list[SecurityEvent],
        unscored_events: list[SecurityEvent],
        uncertainties: list[str],
        spoof_override_applied: bool,
        cross_modal_boost_applied: bool,
    ) -> str:
        if risk_level == RiskLevel.INSUFFICIENT_EVIDENCE:
            unavail_notes = ", ".join(
                f"{e.source_module}={e.status.value}" for e in unscored_events
            )
            detail = f" Unscored signals: {unavail_notes}." if unavail_notes else ""
            return (
                "Insufficient valid scored evidence in the active window to determine risk."
                f"{detail}"
            )

        signal_parts = [
            f"{e.event_type.value}[{e.source_module}]={e.status.value}"
            f"(risk={e.risk_score:.2f}, ref={e.evidence_reference})"
            for e in selected_events
            if e.risk_score is not None
        ]
        modifiers: list[str] = []
        if spoof_override_applied:
            modifiers.append("anti-spoof safety floor enforced")
        if cross_modal_boost_applied:
            modifiers.append("cross-modal audio+URL escalation applied")

        score_text = f"{aggregated_risk_score:.3f}" if aggregated_risk_score is not None else "N/A"
        mod_text = f" Modifiers: {'; '.join(modifiers)}." if modifiers else ""
        uncertainty_text = (
            f" Uncertainties ({len(uncertainties)}): {', '.join(uncertainties[:4])}."
            if uncertainties
            else ""
        )
        return (
            f"Baseline risk {risk_level.value} (score={score_text}) from "
            f"{', '.join(signal_parts)}.{mod_text}{uncertainty_text}"
        )
