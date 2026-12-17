"""Offline source authorization security tests."""

from datetime import datetime, timedelta, timezone

import pytest

from core.intelligence.sources.models import (
    IntelligenceSource,
    SourceCategory,
    SourceStatus,
    TransportType,
)

from core.intelligence.sources.registry import (
    SourceRegistry,
)

from core.intelligence.sources.authorization import (
    SourceGrant,
    SourcePermission,
    SourceAuthorizationEngine,
)


NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)

VIEW = SourcePermission.VIEW_SOURCE
USE = SourcePermission.USE_OFFLINE_SOURCE
APPROVE = SourcePermission.APPROVE_SOURCE


def source(status=SourceStatus.APPROVED):
    return IntelligenceSource(
        source_id="lab-01",
        display_name="Synthetic Lab",
        category=SourceCategory.LABORATORY,
        transport=TransportType.OFFLINE,
        status=status,
    )


def grant(**changes):
    values = {
        "principal_id": "analyst",
        "source_id": "lab-01",
        "permissions": frozenset({VIEW, USE, APPROVE}),
        "created_at": NOW - timedelta(hours=1),
        "expires_at": NOW + timedelta(hours=1),
    }

    values.update(changes)

    return SourceGrant(**values)


def engine(
    monkeypatch,
    status=SourceStatus.APPROVED,
    grants=None,
):
    registry = SourceRegistry((source(status),))

    result = SourceAuthorizationEngine(
        registry,
        (grant(),) if grants is None else grants,
    )

    monkeypatch.setattr(result, "_now", lambda: NOW)

    return result


def test_authorized_view(monkeypatch):
    auth = engine(monkeypatch)
    assert auth.authorize("analyst", "lab-01", VIEW)


def test_authorized_offline_use(monkeypatch):
    auth = engine(monkeypatch)
    assert auth.authorize("analyst", "lab-01", USE)


def test_no_grant(monkeypatch):
    auth = engine(monkeypatch, grants=())
    assert not auth.authorize("analyst", "lab-01", VIEW)


@pytest.mark.parametrize("principal", [
    None, True, "", "unknown", "invalid principal",
])
def test_invalid_principal(monkeypatch, principal):
    auth = engine(monkeypatch)
    assert not auth.authorize(principal, "lab-01", VIEW)


@pytest.mark.parametrize("source_id", [
    None, True, "", "unknown", "invalid source",
])
def test_invalid_source(monkeypatch, source_id):
    auth = engine(monkeypatch)
    assert not auth.authorize("analyst", source_id, VIEW)


@pytest.mark.parametrize("permission", [
    None, True, "", "view_source", 123,
])
def test_invalid_permission(monkeypatch, permission):
    auth = engine(monkeypatch)
    assert not auth.authorize(
        "analyst", "lab-01", permission
    )


@pytest.mark.parametrize("status", list(SourceStatus))
def test_offline_status(monkeypatch, status):
    auth = engine(monkeypatch, status=status)

    assert auth.authorize(
        "analyst", "lab-01", USE
    ) is (status is SourceStatus.APPROVED)


def test_expired_grant(monkeypatch):
    auth = engine(
        monkeypatch,
        grants=(grant(expires_at=NOW),),
    )

    assert not auth.authorize("analyst", "lab-01", VIEW)


def test_future_grant(monkeypatch):
    auth = engine(
        monkeypatch,
        grants=(grant(
            created_at=NOW + timedelta(minutes=1),
        ),),
    )

    assert not auth.authorize("analyst", "lab-01", VIEW)


def test_missing_permission(monkeypatch):
    auth = engine(monkeypatch)

    assert not auth.authorize(
        "analyst",
        "lab-01",
        SourcePermission.REVOKE_SOURCE,
    )


def test_valid_approval(monkeypatch):
    auth = engine(
        monkeypatch,
        status=SourceStatus.PROPOSED,
    )

    assert auth.authorize_transition(
        "analyst", "lab-01", SourceStatus.APPROVED
    )


def test_revoked_cannot_be_approved(monkeypatch):
    auth = engine(
        monkeypatch,
        status=SourceStatus.REVOKED,
    )

    assert not auth.authorize_transition(
        "analyst", "lab-01", SourceStatus.APPROVED
    )


def test_transition_requires_permission(monkeypatch):
    auth = engine(monkeypatch)

    assert not auth.authorize_transition(
        "analyst", "lab-01", SourceStatus.REVOKED
    )


@pytest.mark.parametrize("transport", [
    TransportType.HTTPS,
    TransportType.TOR,
])
def test_external_approval_blocked(monkeypatch, transport):
    external = IntelligenceSource(
        source_id="lab-01",
        display_name="Synthetic External Fixture",
        category=SourceCategory.BREACH_METADATA,
        transport=transport,
    )

    auth = SourceAuthorizationEngine(
        SourceRegistry((external,)),
        (grant(),),
    )

    monkeypatch.setattr(auth, "_now", lambda: NOW)

    assert not auth.authorize_transition(
        "analyst", "lab-01", SourceStatus.APPROVED
    )


@pytest.mark.parametrize("changes", [
    {"principal_id": None},
    {"source_id": ""},
    {"permissions": frozenset()},
    {"permissions": {"view_source"}},
    {"permissions": frozenset({"view_source"})},
    {"created_at": NOW.replace(tzinfo=None)},
    {"expires_at": NOW.replace(tzinfo=None)},
    {"expires_at": NOW - timedelta(hours=2)},
])
def test_invalid_grant(changes):
    with pytest.raises(ValueError):
        grant(**changes)


def test_unknown_grant_source():
    with pytest.raises(ValueError):
        SourceAuthorizationEngine(
            SourceRegistry((source(),)),
            (grant(source_id="unknown"),),
        )


def test_invalid_registry():
    with pytest.raises(ValueError):
        SourceAuthorizationEngine(None)


def test_invalid_grant_collection():
    with pytest.raises(ValueError):
        SourceAuthorizationEngine(
            SourceRegistry((source(),)),
            [],
        )


def test_invalid_grant_record():
    with pytest.raises(ValueError):
        SourceAuthorizationEngine(
            SourceRegistry((source(),)),
            (object(),),
        )


def test_grant_capacity():
    with pytest.raises(ValueError):
        SourceAuthorizationEngine(
            SourceRegistry((source(),)),
            (grant(),) * 1025,
        )
