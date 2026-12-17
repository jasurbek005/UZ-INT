"""Additional source authorization hardening tests."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest

from core.intelligence.sources.models import (
    IntelligenceSource,
    SourceCategory,
    SourceStatus,
    TransportType,
)

from core.intelligence.sources.registry import SourceRegistry

from core.intelligence.sources.authorization import (
    SourceGrant,
    SourcePermission,
    SourceAuthorizationEngine,
    MAX_GRANT_LIFETIME,
)


NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)

VIEW = SourcePermission.VIEW_SOURCE
USE = SourcePermission.USE_OFFLINE_SOURCE
APPROVE = SourcePermission.APPROVE_SOURCE
SUSPEND = SourcePermission.SUSPEND_SOURCE
REVOKE = SourcePermission.REVOKE_SOURCE


def make_source(
    source_id="lab-01",
    status=SourceStatus.APPROVED,
):
    return IntelligenceSource(
        source_id=source_id,
        display_name="Synthetic Laboratory",
        category=SourceCategory.LABORATORY,
        transport=TransportType.OFFLINE,
        status=status,
    )


def make_grant(**changes):
    values = {
        "principal_id": "analyst",
        "source_id": "lab-01",
        "permissions": frozenset({
            VIEW, USE, APPROVE, SUSPEND, REVOKE,
        }),
        "created_at": NOW - timedelta(hours=1),
        "expires_at": NOW + timedelta(hours=1),
    }

    values.update(changes)

    return SourceGrant(**values)


def make_engine(
    monkeypatch,
    grants=None,
    status=SourceStatus.APPROVED,
):
    registry = SourceRegistry((
        make_source("lab-01", status),
        make_source("lab-02", status),
    ))

    auth = SourceAuthorizationEngine(
        registry,
        (make_grant(),) if grants is None else grants,
    )

    monkeypatch.setattr(auth, "_now", lambda: NOW)

    return auth


def test_maximum_lifetime_boundary():
    grant = make_grant(
        created_at=NOW,
        expires_at=NOW + MAX_GRANT_LIFETIME,
    )

    assert (
        grant.expires_at - grant.created_at
        == timedelta(days=30)
    )


@pytest.mark.parametrize("extra", [
    timedelta(microseconds=1),
    timedelta(seconds=1),
    timedelta(days=1),
    timedelta(days=365),
])
def test_excessive_lifetime(extra):
    with pytest.raises(ValueError):
        make_grant(
            created_at=NOW,
            expires_at=NOW + MAX_GRANT_LIFETIME + extra,
        )


def test_duplicate_grants():
    first = make_grant()
    second = make_grant()

    assert first == second

    with pytest.raises(ValueError):
        SourceAuthorizationEngine(
            SourceRegistry((make_source(),)),
            (first, second),
        )


def test_distinct_grants(monkeypatch):
    auth = make_engine(
        monkeypatch,
        grants=(
            make_grant(),
            make_grant(principal_id="reader"),
        ),
    )

    assert auth.authorize("analyst", "lab-01", VIEW)
    assert auth.authorize("reader", "lab-01", VIEW)


@pytest.mark.parametrize("error", [
    RuntimeError,
    ValueError,
    OverflowError,
    OSError,
])
def test_clock_failure(monkeypatch, error):
    auth = make_engine(monkeypatch)

    def failed_clock():
        raise error("Synthetic clock failure")

    monkeypatch.setattr(auth, "_now", failed_clock)

    assert auth.authorize(
        "analyst", "lab-01", VIEW
    ) is False


@pytest.mark.parametrize("value", [
    None,
    True,
    123,
    "2026-12-18",
    NOW.replace(tzinfo=None),
    NOW.replace(fold=1),
    NOW.astimezone(timezone(timedelta(hours=5))),
])
def test_invalid_clock(monkeypatch, value):
    auth = make_engine(monkeypatch)

    monkeypatch.setattr(auth, "_now", lambda: value)

    assert not auth.authorize(
        "analyst", "lab-01", VIEW
    )


@pytest.mark.parametrize("offset,expected", [
    (-1, False),
    (0, True),
    (1, True),
])
def test_creation_boundary(monkeypatch, offset, expected):
    auth = make_engine(
        monkeypatch,
        grants=(make_grant(created_at=NOW),),
    )

    monkeypatch.setattr(
        auth,
        "_now",
        lambda: NOW + timedelta(microseconds=offset),
    )

    assert auth.authorize(
        "analyst", "lab-01", VIEW
    ) is expected


@pytest.mark.parametrize("offset,expected", [
    (-1, True),
    (0, False),
    (1, False),
])
def test_expiration_boundary(monkeypatch, offset, expected):
    auth = make_engine(
        monkeypatch,
        grants=(make_grant(expires_at=NOW),),
    )

    monkeypatch.setattr(
        auth,
        "_now",
        lambda: NOW + timedelta(microseconds=offset),
    )

    assert auth.authorize(
        "analyst", "lab-01", VIEW
    ) is expected


@pytest.mark.parametrize("permission", list(SourcePermission))
def test_cross_source_isolation(monkeypatch, permission):
    auth = make_engine(monkeypatch)

    assert not auth.authorize(
        "analyst", "lab-02", permission
    )


@pytest.mark.parametrize("permission", list(SourcePermission))
def test_cross_principal_isolation(monkeypatch, permission):
    auth = make_engine(monkeypatch)

    assert not auth.authorize(
        "another-user", "lab-01", permission
    )


@pytest.mark.parametrize("status,target,expected", [
    (SourceStatus.PROPOSED, SourceStatus.APPROVED, True),
    (SourceStatus.PROPOSED, SourceStatus.SUSPENDED, False),
    (SourceStatus.PROPOSED, SourceStatus.REVOKED, True),
    (SourceStatus.APPROVED, SourceStatus.SUSPENDED, True),
    (SourceStatus.APPROVED, SourceStatus.REVOKED, True),
    (SourceStatus.SUSPENDED, SourceStatus.APPROVED, True),
    (SourceStatus.SUSPENDED, SourceStatus.REVOKED, True),
    (SourceStatus.REVOKED, SourceStatus.APPROVED, False),
    (SourceStatus.REVOKED, SourceStatus.SUSPENDED, False),
    (SourceStatus.REVOKED, SourceStatus.REVOKED, False),
])
def test_authorized_transitions(
    monkeypatch, status, target, expected,
):
    auth = make_engine(monkeypatch, status=status)

    assert auth.authorize_transition(
        "analyst", "lab-01", target
    ) is expected


@pytest.mark.parametrize("target", [
    SourceStatus.SUSPENDED,
    SourceStatus.REVOKED,
])
def test_transition_without_permission(monkeypatch, target):
    auth = make_engine(
        monkeypatch,
        grants=(make_grant(
            permissions=frozenset({VIEW}),
        ),),
    )

    assert not auth.authorize_transition(
        "analyst", "lab-01", target
    )


def test_concurrent_authorization(monkeypatch):
    auth = make_engine(monkeypatch)

    def check(_):
        return (
            auth.authorize("analyst", "lab-01", USE),
            auth.authorize("analyst", "lab-02", USE),
            auth.authorize("unknown", "lab-01", USE),
        )

    with ThreadPoolExecutor(max_workers=4) as executor:
        results = tuple(executor.map(check, range(100)))

    assert all(
        result == (True, False, False)
        for result in results
    )


def test_external_access_remains_disabled(monkeypatch):
    auth = make_engine(monkeypatch)

    assert not auth._registry.external_access_allowed(
        "lab-01"
    )
