"""Pure offline source lifecycle policy.

This module does not grant authorization,
persist transitions or activate providers.
"""

from types import MappingProxyType

from core.intelligence.sources.models import (
    SourceStatus,
)


_ALLOWED_TRANSITIONS = MappingProxyType({
    SourceStatus.PROPOSED: frozenset({
        SourceStatus.APPROVED,
        SourceStatus.REVOKED,
    }),
    SourceStatus.APPROVED: frozenset({
        SourceStatus.SUSPENDED,
        SourceStatus.REVOKED,
    }),
    SourceStatus.SUSPENDED: frozenset({
        SourceStatus.APPROVED,
        SourceStatus.REVOKED,
    }),
    SourceStatus.REVOKED: frozenset(),
})


def is_transition_allowed(
    current: SourceStatus,
    target: SourceStatus,
) -> bool:
    """Check structural lifecycle eligibility only."""

    if type(current) is not SourceStatus:
        return False

    if type(target) is not SourceStatus:
        return False

    return target in _ALLOWED_TRANSITIONS[current]


def allowed_transitions(
    current: SourceStatus,
) -> tuple[SourceStatus, ...]:

    if type(current) is not SourceStatus:
        return ()

    return tuple(sorted(
        _ALLOWED_TRANSITIONS[current],
        key=lambda status: status.value,
    ))
