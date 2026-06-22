"""InvestigationState helpers used by orchestrator nodes (Layer ② memory).

These are pure functions over InvestigationState — no side effects.
The orchestrator calls them to make stop / re-plan decisions.
"""

from ..models import InvestigationState


def budget_exhausted(state: InvestigationState) -> bool:
    """True if any hard budget limit has been reached."""
    b = state.budget
    return (
        b.iterations_used >= b.max_iterations
        or b.api_calls_used >= b.max_api_calls
        or b.tokens_used >= b.max_tokens
    )


def sources_exhausted(state: InvestigationState) -> bool:
    """True if every planned source has already been queried."""
    if state.plan is None:
        return False
    return set(state.queried_sources) >= set(state.plan.selected_sources)


def has_new_evidence(state: InvestigationState, prev_count: int) -> bool:
    """True if this iteration produced at least one new evidence item."""
    return len(state.evidence) > prev_count
