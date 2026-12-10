from datetime import datetime, timedelta, timezone

import pytest

from core.inventory.models import (
    Asset,
    AssetType,
    Criticality,
)

from core.inventory.engine import AssetInventory

from core.authorization.engine import AuthorizationEngine

from core.authorization.models import (
    AuthorizationGrant,
    Permission,
)


@pytest.fixture
def assets():
    return (
        Asset(
            "lab-01",
            "Ubuntu Lab",
            AssetType.SERVER,
            "lab-admin",
            Criticality.HIGH,
        ),
        Asset(
            "lab-02",
            "Windows Lab",
            AssetType.WORKSTATION,
            "lab-admin",
            Criticality.MEDIUM,
        ),
    )


@pytest.fixture
def inventory(assets):
    grant = AuthorizationGrant(
        "analyst-01",
        "lab-01",
        frozenset({Permission.VIEW_ASSET}),
        datetime.now(timezone.utc) + timedelta(hours=1),
    )

    authorization = AuthorizationEngine((grant,))

    return AssetInventory(authorization, assets)


def test_authorized_asset(inventory):
    asset = inventory.get_asset("analyst-01", "lab-01")
    assert asset is not None
    assert asset.name == "Ubuntu Lab"


def test_unauthorized_asset(inventory):
    assert inventory.get_asset(
        "analyst-01", "lab-02"
    ) is None


def test_unknown_principal(inventory):
    assert inventory.get_asset(
        "unknown", "lab-01"
    ) is None


def test_unknown_asset(inventory):
    assert inventory.get_asset(
        "analyst-01", "unknown"
    ) is None


def test_filtered_inventory(inventory):
    result = inventory.list_assets("analyst-01")
    assert len(result) == 1
    assert result[0].asset_id == "lab-01"


def test_default_deny(assets):
    inventory = AssetInventory(
        AuthorizationEngine(),
        assets,
    )
    assert inventory.list_assets("analyst-01") == ()


def test_duplicate_asset(assets):
    with pytest.raises(ValueError):
        AssetInventory(
            AuthorizationEngine(),
            (assets[0], assets[0]),
        )


def test_invalid_asset():
    with pytest.raises(ValueError):
        AssetInventory(
            AuthorizationEngine(),
            ("invalid",),
        )


def test_invalid_asset_id():
    with pytest.raises(ValueError):
        Asset(
            "",
            "Test",
            AssetType.SERVER,
            "admin",
            Criticality.LOW,
        )


def test_unsupported_environment():
    with pytest.raises(ValueError):
        Asset(
            "lab-03",
            "Test",
            AssetType.SERVER,
            "admin",
            Criticality.LOW,
            environment="production",
        )
