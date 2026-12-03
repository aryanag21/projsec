"""Enforced six-state finding lifecycle FSM and regression handling."""

from app.core.errors import ValidationError
from shared.schemas.enums import FindingLifecycleState

# Exact 6 allowed states; transitions allow structured triage while blocking no-ops.
_VALID_TRANSITIONS: dict[FindingLifecycleState, set[FindingLifecycleState]] = {
    FindingLifecycleState.OPEN: {
        FindingLifecycleState.UNDER_REVIEW,
        FindingLifecycleState.CONFIRMED,
        FindingLifecycleState.FALSE_POSITIVE,
        FindingLifecycleState.RESOLVED,
        FindingLifecycleState.ACCEPTED_RISK,
    },
    FindingLifecycleState.UNDER_REVIEW: {
        FindingLifecycleState.OPEN,
        FindingLifecycleState.CONFIRMED,
        FindingLifecycleState.FALSE_POSITIVE,
        FindingLifecycleState.RESOLVED,
        FindingLifecycleState.ACCEPTED_RISK,
    },
    FindingLifecycleState.CONFIRMED: {
        FindingLifecycleState.UNDER_REVIEW,
        FindingLifecycleState.FALSE_POSITIVE,
        FindingLifecycleState.RESOLVED,
        FindingLifecycleState.ACCEPTED_RISK,
    },
    FindingLifecycleState.FALSE_POSITIVE: {
        FindingLifecycleState.OPEN,
        FindingLifecycleState.UNDER_REVIEW,
        FindingLifecycleState.CONFIRMED,
    },
    FindingLifecycleState.RESOLVED: {
        FindingLifecycleState.OPEN,
        FindingLifecycleState.UNDER_REVIEW,
        FindingLifecycleState.CONFIRMED,
    },
    FindingLifecycleState.ACCEPTED_RISK: {
        FindingLifecycleState.OPEN,
        FindingLifecycleState.UNDER_REVIEW,
        FindingLifecycleState.CONFIRMED,
        FindingLifecycleState.RESOLVED,
    },
}


def validate_lifecycle_transition(
    current: FindingLifecycleState, target: FindingLifecycleState
) -> None:
    """Ensure transition between the 6 exact finding states is permitted."""
    if current == target:
        return
    allowed = _VALID_TRANSITIONS.get(current, set())
    if target not in allowed:
        raise ValidationError(
            f"Invalid finding status transition from '{current.value}' to '{target.value}'."
        )


def resolve_redetection_status(
    current: FindingLifecycleState,
) -> tuple[FindingLifecycleState, bool]:
    """Determine status when an identical finding fingerprint is observed in a new scan.

    Returns (new_status, is_regression).
    - false positive / accepted risk stay suppressed across re-scans.
    - resolved reopens automatically to 'open' as a regression.
    """
    if current in {FindingLifecycleState.FALSE_POSITIVE, FindingLifecycleState.ACCEPTED_RISK}:
        return current, False
    if current == FindingLifecycleState.RESOLVED:
        return FindingLifecycleState.OPEN, True
    return current, False
