"""Alert lifecycle management with cooldown, deduplication, escalation, and dismissal (AX-110)."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone

from ai_engine.fusion.schemas import AlertState, FusionDecision, RiskLevel

_SEVERITY_RANK: dict[RiskLevel, int] = {
    RiskLevel.INSUFFICIENT_EVIDENCE: 0,
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.CRITICAL: 4,
}


@dataclass(frozen=True)
class AlertRecord:
    """Tracked alert state for a correlation key."""

    alert_key: str
    state: AlertState
    risk_level: RiskLevel
    last_decision_id: str
    first_triggered_utc: datetime
    last_updated_utc: datetime
    last_notified_utc: datetime | None
    suppressed_count: int = 0


@dataclass(frozen=True)
class AlertTransition:
    """Result of processing a FusionDecision through the AlertManager."""

    record: AlertRecord
    should_notify_user: bool
    reason: str


class AlertManager:
    """Prevents alert fatigue while guaranteeing escalation on higher severity."""

    def __init__(
        self,
        *,
        cooldown_seconds: float = 120.0,
        expiration_seconds: float = 900.0,
    ) -> None:
        if cooldown_seconds < 0:
            raise ValueError("cooldown_seconds must be non-negative.")
        if expiration_seconds <= 0:
            raise ValueError("expiration_seconds must be positive.")
        self._cooldown = timedelta(seconds=cooldown_seconds)
        self._expiration = timedelta(seconds=expiration_seconds)
        self._alerts: dict[str, AlertRecord] = {}

    def process_decision(
        self,
        decision: FusionDecision,
        *,
        now_utc: datetime | None = None,
    ) -> AlertTransition:
        """Evaluate a FusionDecision and transition alert state deterministically."""
        now = (now_utc or decision.evaluated_at_utc).astimezone(timezone.utc)
        alert_key = decision.correlation_id or "__global__"
        existing = self._alerts.get(alert_key)

        if existing is not None and (now - existing.last_updated_utc) >= self._expiration:
            existing = replace(existing, state=AlertState.EXPIRED, last_updated_utc=now)
            self._alerts[alert_key] = existing

        incoming_rank = _SEVERITY_RANK[decision.risk_level]

        # Non-alertable levels (LOW / INSUFFICIENT_EVIDENCE)
        if incoming_rank < _SEVERITY_RANK[RiskLevel.MEDIUM]:
            if existing is None or existing.state == AlertState.EXPIRED:
                record = AlertRecord(
                    alert_key=alert_key,
                    state=AlertState.EXPIRED,
                    risk_level=decision.risk_level,
                    last_decision_id=decision.decision_id,
                    first_triggered_utc=now,
                    last_updated_utc=now,
                    last_notified_utc=None,
                )
                self._alerts[alert_key] = record
                return AlertTransition(
                    record=record,
                    should_notify_user=False,
                    reason="Risk below alert threshold; no user notification required.",
                )

            expired = replace(
                existing,
                state=AlertState.EXPIRED,
                risk_level=decision.risk_level,
                last_decision_id=decision.decision_id,
                last_updated_utc=now,
            )
            self._alerts[alert_key] = expired
            return AlertTransition(
                record=expired,
                should_notify_user=False,
                reason="Risk resolved below alert threshold; alert expired.",
            )

        # Fresh or previously expired alert -> NEW
        if existing is None or existing.state == AlertState.EXPIRED:
            record = AlertRecord(
                alert_key=alert_key,
                state=AlertState.NEW,
                risk_level=decision.risk_level,
                last_decision_id=decision.decision_id,
                first_triggered_utc=now,
                last_updated_utc=now,
                last_notified_utc=now,
            )
            self._alerts[alert_key] = record
            return AlertTransition(
                record=record,
                should_notify_user=True,
                reason=f"New {decision.risk_level.value} risk alert triggered.",
            )

        existing_rank = _SEVERITY_RANK[existing.risk_level]

        # Severity escalation ALWAYS breaks cooldown or dismissal
        if incoming_rank > existing_rank:
            escalated = replace(
                existing,
                state=AlertState.ESCALATED,
                risk_level=decision.risk_level,
                last_decision_id=decision.decision_id,
                last_updated_utc=now,
                last_notified_utc=now,
            )
            self._alerts[alert_key] = escalated
            return AlertTransition(
                record=escalated,
                should_notify_user=True,
                reason=(
                    f"Alert escalated from {existing.risk_level.value} "
                    f"to {decision.risk_level.value}."
                ),
            )

        # Respect user dismissal for equal/lower severity within cooldown
        if existing.state == AlertState.DISMISSED:
            within_cooldown = (
                existing.last_notified_utc is not None
                and (now - existing.last_updated_utc) < self._cooldown
            )
            if within_cooldown:
                updated = replace(
                    existing,
                    last_decision_id=decision.decision_id,
                    last_updated_utc=now,
                    suppressed_count=existing.suppressed_count + 1,
                )
                self._alerts[alert_key] = updated
                return AlertTransition(
                    record=updated,
                    should_notify_user=False,
                    reason="Alert remains dismissed within cooldown for non-escalated severity.",
                )

            reopened = replace(
                existing,
                state=AlertState.ACTIVE,
                risk_level=decision.risk_level,
                last_decision_id=decision.decision_id,
                last_updated_utc=now,
                last_notified_utc=now,
            )
            self._alerts[alert_key] = reopened
            return AlertTransition(
                record=reopened,
                should_notify_user=True,
                reason="Alert reactivated after cooldown elapsed.",
            )

        # Cooldown suppression for repeated equal/lower severity
        in_cooldown = (
            existing.last_notified_utc is not None
            and (now - existing.last_notified_utc) < self._cooldown
        )
        if in_cooldown:
            suppressed = replace(
                existing,
                state=AlertState.COOLDOWN_SUPPRESSED,
                last_decision_id=decision.decision_id,
                last_updated_utc=now,
                suppressed_count=existing.suppressed_count + 1,
            )
            self._alerts[alert_key] = suppressed
            return AlertTransition(
                record=suppressed,
                should_notify_user=False,
                reason="Repeated alert suppressed during active cooldown window.",
            )

        # Cooldown expired -> re-notify as ACTIVE
        active = replace(
            existing,
            state=AlertState.ACTIVE,
            risk_level=decision.risk_level,
            last_decision_id=decision.decision_id,
            last_updated_utc=now,
            last_notified_utc=now,
        )
        self._alerts[alert_key] = active
        return AlertTransition(
            record=active,
            should_notify_user=True,
            reason="Alert cooldown elapsed; re-notifying active risk.",
        )

    def dismiss(
        self,
        correlation_id: str | None = None,
        *,
        now_utc: datetime | None = None,
    ) -> AlertRecord | None:
        """Mark an existing alert as dismissed by the user."""
        alert_key = correlation_id or "__global__"
        existing = self._alerts.get(alert_key)
        if existing is None or existing.state == AlertState.EXPIRED:
            return existing
        now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        dismissed = replace(existing, state=AlertState.DISMISSED, last_updated_utc=now)
        self._alerts[alert_key] = dismissed
        return dismissed

    def expire_stale(self, now_utc: datetime) -> list[str]:
        """Expire all non-expired alerts past the inactivity threshold."""
        now = now_utc.astimezone(timezone.utc)
        expired_keys: list[str] = []
        for key, record in list(self._alerts.items()):
            if (
                record.state != AlertState.EXPIRED
                and (now - record.last_updated_utc) >= self._expiration
            ):
                self._alerts[key] = replace(
                    record, state=AlertState.EXPIRED, last_updated_utc=now
                )
                expired_keys.append(key)
        return expired_keys

    def get_alert(self, correlation_id: str | None = None) -> AlertRecord | None:
        return self._alerts.get(correlation_id or "__global__")
