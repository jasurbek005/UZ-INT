"""Exhaustive source lifecycle policy tests."""

from enum import Enum

import pytest

from core.intelligence.sources.models import SourceStatus

from core.intelligence.sources.lifecycle import (
    is_transition_allowed,
    allowed_transitions,
)


P = SourceStatus.PROPOSED
A = SourceStatus.APPROVED
S = SourceStatus.SUSPENDED
R = SourceStatus.REVOKED


EXPECTED = {
    (P, A),
    (P, R),
    (A, S),
    (A, R),
    (S, A),
    (S, R),
}


class ForeignStatus(str, Enum):
    APPROVED = "approved"


INVALID_VALUES = [
    None,
    True,
    False,
    0,
    1,
    "",
    "approved",
    "revoked",
    b"approved",
    [],
    {},
    object(),
    ForeignStatus.APPROVED,
]


@pytest.mark.parametrize("current", list(SourceStatus))
@pytest.mark.parametrize("target", list(SourceStatus))
def test_transition_matrix(current, target):
    assert is_transition_allowed(
        current,
        target,
    ) is ((current, target) in EXPECTED)


@pytest.mark.parametrize("value", INVALID_VALUES)
def test_invalid_current_status(value):
    assert is_transition_allowed(value, A) is False


@pytest.mark.parametrize("value", INVALID_VALUES)
def test_invalid_target_status(value):
    assert is_transition_allowed(P, value) is False


@pytest.mark.parametrize("value", INVALID_VALUES)
def test_invalid_transition_inventory(value):
    assert allowed_transitions(value) == ()


@pytest.mark.parametrize("current", list(SourceStatus))
def test_transition_inventory(current):
    expected = {
        target
        for source, target in EXPECTED
        if source is current
    }

    actual = allowed_transitions(current)

    assert type(actual) is tuple
    assert set(actual) == expected

    assert actual == tuple(sorted(
        expected,
        key=lambda status: status.value,
    ))


def test_revoked_is_terminal():
    assert allowed_transitions(R) == ()

    assert all(
        not is_transition_allowed(R, target)
        for target in SourceStatus
    )


def test_no_self_transitions():
    assert all(
        not is_transition_allowed(status, status)
        for status in SourceStatus
    )


def test_proposed_cannot_skip_to_suspended():
    assert not is_transition_allowed(P, S)


def test_suspended_cannot_return_to_proposed():
    assert not is_transition_allowed(S, P)


def test_inventory_consistency():
    for current in SourceStatus:
        for target in SourceStatus:
            assert (
                target in allowed_transitions(current)
            ) is is_transition_allowed(current, target)
