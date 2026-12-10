from datetime import datetime, timedelta, timezone

import pytest

from core.authorization.engine import AuthorizationEngine
from core.authorization.models import (
    AuthorizationGrant,
    Permission,
)


@pytest.fixture
def engine():
    grant = AuthorizationGrant(
        principal_id="analyst-01",
        asset_id="lab-server-01",
        permissions=frozenset({
            Permission.VIEW_ASSET,
            Permission.ANALYZE_EVIDENCE,
        }),
        expires_at=(
            datetime.now(timezone.utc)
            + timedelta(hours=1)
        ),
    )

    return AuthorizationEngine((grant,))


def test_default_deny():
    result = AuthorizationEngine().authorize(
        "analyst-01",
        "lab-server-01",
        Permission.VIEW_ASSET,
    )
    assert result.allowed is False


def test_valid_permission(engine):
    result = engine.authorize(
        "analyst-01",
        "lab-server-01",
        Permission.VIEW_ASSET,
    )
    assert result.allowed is True


def test_analysis_permission(engine):
    assert engine.authorize(
        "analyst-01",
        "lab-server-01",
        Permission.ANALYZE_EVIDENCE,
    ).allowed is True


def test_unknown_principal(engine):
    assert not engine.authorize(
        "unknown",
        "lab-server-01",
        Permission.VIEW_ASSET,
    ).allowed


def test_unknown_asset(engine):
    assert not engine.authorize(
        "analyst-01",
        "unknown-server",
        Permission.VIEW_ASSET,
    ).allowed


def test_missing_permission(engine):
    assert not engine.authorize(
        "analyst-01",
        "lab-server-01",
        Permission.GENERATE_REPORT,
    ).allowed


def test_expired_grant():
    grant = AuthorizationGrant(
        "analyst-01",
        "lab-server-01",
        frozenset({Permission.VIEW_ASSET}),
        datetime.now(timezone.utc) - timedelta(seconds=1),
    )

    assert not AuthorizationEngine((grant,)).authorize(
        "analyst-01",
        "lab-server-01",
        Permission.VIEW_ASSET,
    ).allowed


@pytest.mark.parametrize("principal", ["", " ", None, 123])
def test_invalid_principal(engine, principal):
    assert not engine.authorize(
        principal,
        "lab-server-01",
        Permission.VIEW_ASSET,
    ).allowed


@pytest.mark.parametrize("asset", ["", " ", None, 123])
def test_invalid_asset(engine, asset):
    assert not engine.authorize(
        "analyst-01",
        asset,
        Permission.VIEW_ASSET,
    ).allowed


def test_invalid_permission(engine):
    assert not engine.authorize(
        "analyst-01",
        "lab-server-01",
        "view_asset",
    ).allowed


def test_naive_expiration():
    grant = AuthorizationGrant(
        "analyst-01",
        "lab-server-01",
        frozenset({Permission.VIEW_ASSET}),
        datetime.now() + timedelta(hours=1),
    )

    assert not AuthorizationEngine((grant,)).authorize(
        "analyst-01",
        "lab-server-01",
        Permission.VIEW_ASSET,
    ).allowed
