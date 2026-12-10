from datetime import datetime, timedelta, timezone

import pytest

from core.authorization.engine import AuthorizationEngine
from core.authorization.models import (
    AuthorizationGrant,
    Permission,
)
from core.inventory.models import (
    Asset,
    AssetType,
    Criticality,
)
from security.audit.engine import AuditEngine
from security.policies.identifiers import valid_identifier


NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)


def make_grant(
    principal="analyst-01",
    asset="lab-01",
    permissions=frozenset({Permission.VIEW_ASSET}),
    expires=NOW + timedelta(hours=1),
):
    return AuthorizationGrant(
        principal,
        asset,
        permissions,
        expires,
    )


def make_engine(monkeypatch, *grants):
    engine = AuthorizationEngine(grants)

    monkeypatch.setattr(
        engine,
        "_now",
        lambda: NOW,
    )

    return engine


@pytest.mark.parametrize("value", [
    "",
    " ",
    None,
    123,
    "a" * 129,
    "user\nname",
    "user\tname",
    "user name",
    "user/name",
    "foydalanuvchié",
])
def test_invalid_identifier(value):
    assert valid_identifier(value) is False


@pytest.mark.parametrize("value", [
    "a",
    "analyst-01",
    "lab_server.01",
    "a" * 128,
])
def test_valid_identifier(value):
    assert valid_identifier(value) is True


@pytest.mark.parametrize("value", [
    "analyst\n01",
    "a" * 129,
    "analyst 01",
])
def test_invalid_principal_grant(monkeypatch, value):
    engine = make_engine(
        monkeypatch,
        make_grant(principal=value),
    )

    assert not engine.authorize(
        value, "lab-01", Permission.VIEW_ASSET
    ).allowed


@pytest.mark.parametrize("value", [
    "lab\n01",
    "a" * 129,
    "lab 01",
])
def test_invalid_asset_grant(monkeypatch, value):
    engine = make_engine(
        monkeypatch,
        make_grant(asset=value),
    )

    assert not engine.authorize(
        "analyst-01", value, Permission.VIEW_ASSET
    ).allowed


@pytest.mark.parametrize("permissions", [
    None,
    set(),
    {Permission.VIEW_ASSET},
    frozenset(),
    frozenset({"view_asset"}),
])
def test_malformed_permissions(monkeypatch, permissions):
    engine = make_engine(
        monkeypatch,
        make_grant(permissions=permissions),
    )

    assert not engine.authorize(
        "analyst-01",
        "lab-01",
        Permission.VIEW_ASSET,
    ).allowed


@pytest.mark.parametrize("expires", [
    None,
    "2027-01-01",
    datetime(2027, 1, 1),
])
def test_invalid_expiration(monkeypatch, expires):
    engine = make_engine(
        monkeypatch,
        make_grant(expires=expires),
    )

    assert not engine.authorize(
        "analyst-01",
        "lab-01",
        Permission.VIEW_ASSET,
    ).allowed


@pytest.mark.parametrize("offset, allowed", [
    (-1, False),
    (0, False),
    (1, True),
])
def test_expiration_boundary(
    monkeypatch, offset, allowed
):
    engine = make_engine(
        monkeypatch,
        make_grant(
            expires=NOW + timedelta(microseconds=offset)
        ),
    )

    assert engine.authorize(
        "analyst-01",
        "lab-01",
        Permission.VIEW_ASSET,
    ).allowed is allowed


def test_timezone_normalization(monkeypatch):
    zone = timezone(timedelta(hours=5))

    expires = (
        NOW + timedelta(seconds=1)
    ).astimezone(zone)

    engine = make_engine(
        monkeypatch,
        make_grant(expires=expires),
    )

    assert engine.authorize(
        "analyst-01",
        "lab-01",
        Permission.VIEW_ASSET,
    ).allowed


def test_malformed_grant_ignored(monkeypatch):
    engine = make_engine(
        monkeypatch,
        None,
        {},
        123,
        make_grant(),
    )

    assert engine.authorize(
        "analyst-01",
        "lab-01",
        Permission.VIEW_ASSET,
    ).allowed


@pytest.mark.parametrize("value", [
    "lab-01",
    "lab 01",
    "lab\n01",
    "a" * 129,
])
def test_audit_policy_consistency(value):
    assert (
        AuditEngine._valid_identifier(value)
        == valid_identifier(value)
    )


@pytest.mark.parametrize("value", [
    "lab 01",
    "lab\n01",
    "a" * 129,
])
def test_inventory_policy_consistency(value):
    with pytest.raises(ValueError):
        Asset(
            value,
            "Ubuntu Lab",
            AssetType.SERVER,
            "admin",
            Criticality.HIGH,
        )
