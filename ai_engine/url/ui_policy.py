"""Safe URL user-handling and navigation gate policy (AX-609)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from ai_engine.contracts import UrlInspectionResult
from ai_engine.fusion.schemas import EventStatus


class LinkUserAction(StrEnum):
    OPEN_ALLOWED_WITH_CONFIRMATION = "OPEN_ALLOWED_WITH_CONFIRMATION"
    WARN_AND_REQUIRE_EXPLICIT_OVERRIDE = "WARN_AND_REQUIRE_EXPLICIT_OVERRIDE"
    BLOCKED_DO_NOT_OPEN = "BLOCKED_DO_NOT_OPEN"


@dataclass(frozen=True)
class SafeLinkGateDecision:
    """Determines how UI must present a scanned URL prior to opening."""

    auto_open_permitted: bool
    user_action: LinkUserAction
    labelled_safe: bool
    warning_message: str | None


def evaluate_link_open_policy(result: UrlInspectionResult) -> SafeLinkGateDecision:
    """Enforce that no link auto-opens and unknown/blocked URLs are never labelled safe."""
    if result.status in {EventStatus.BLOCKED, EventStatus.MALICIOUS}:
        return SafeLinkGateDecision(
            auto_open_permitted=False,
            user_action=LinkUserAction.BLOCKED_DO_NOT_OPEN,
            labelled_safe=False,
            warning_message=(
                f"Link blocked ({result.status.value}): {result.explanation}"
            ),
        )

    if result.status in {EventStatus.SUSPICIOUS, EventStatus.UNKNOWN}:
        return SafeLinkGateDecision(
            auto_open_permitted=False,
            user_action=LinkUserAction.WARN_AND_REQUIRE_EXPLICIT_OVERRIDE,
            labelled_safe=False,
            warning_message=(
                f"Caution ({result.status.value}): do not open unless verified independently."
            ),
        )

    # Even for BENIGN, auto-open is False until explicit user tap
    return SafeLinkGateDecision(
        auto_open_permitted=False,
        user_action=LinkUserAction.OPEN_ALLOWED_WITH_CONFIRMATION,
        labelled_safe=True,
        warning_message=None,
    )
