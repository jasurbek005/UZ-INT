from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict

import pytest

from core.authorization.engine import AuthorizationEngine
from core.authorization.models import (
    AuthorizationGrant,
    Permission,
)
from core.inventory.engine import AssetInventory
from core.inventory.models import (
    Asset,
    AssetType,
    Criticality,
)

from security.audit.engine import AuditEngine
from security.audit.models import AuditAction, AuditOutcome
from security.audit.integration import (
    AuditIntegration,
    AuditUnavailableError,
)


@pytest.fixture
def system():
    asset = Asset(
        "lab-01",
        "Ubuntu Lab",
        AssetType.SERVER,
        "admin",
        Criticality.HIGH,
    )

    grant = AuthorizationGrant(
        "analyst",
        "lab-01",
        frozenset(Permission),
        datetime.now(timezone.utc)
        + timedelta(hours=1),
    )

    auth = AuthorizationEngine((grant,))
    inventory = AssetInventory(auth, (asset,))
    audit = AuditEngine()

    integration = AuditIntegration(
        audit, auth, inventory
    )

    return integration, audit, auth, inventory


def test_authorization_success(system):
    integration, audit, _, _ = system

    decision = integration.authorize(
        "analyst",
        "lab-01",
        Permission.VIEW_ASSET,
    )

    assert decision.allowed

    record, = audit.records()

    assert record.action is AuditAction.AUTHORIZATION
    assert record.outcome is AuditOutcome.SUCCESS


def test_authorization_denied(system):
    integration, audit, _, _ = system

    decision = integration.authorize(
        "unknown",
        "lab-01",
        Permission.VIEW_ASSET,
    )

    assert not decision.allowed

    record, = audit.records()

    assert record.outcome is AuditOutcome.DENIED


def test_invalid_permission_denied(system):
    integration, audit, _, _ = system

    decision = integration.authorize(
        "analyst", "lab-01", "invalid"
    )

    assert not decision.allowed
    assert audit.records()[0].outcome is AuditOutcome.DENIED


def test_asset_view_success(system):
    integration, audit, _, _ = system

    asset = integration.view_asset(
        "analyst", "lab-01"
    )

    assert asset is not None

    record, = audit.records()

    assert record.action is AuditAction.VIEW_ASSET
    assert record.outcome is AuditOutcome.SUCCESS


def test_asset_view_denied(system):
    integration, audit, _, _ = system

    assert integration.view_asset(
        "unknown", "lab-01"
    ) is None

    assert audit.records()[0].outcome is AuditOutcome.DENIED


def test_cross_asset_denied(system):
    integration, audit, _, _ = system

    assert integration.view_asset(
        "analyst", "lab-02"
    ) is None

    assert audit.records()[0].outcome is AuditOutcome.DENIED


@pytest.mark.parametrize("principal", [
    "",
    None,
    "invalid\nprincipal",
    "x" * 129,
])
def test_invalid_principal(system, principal):
    integration, audit, _, _ = system

    with pytest.raises(ValueError):
        integration.view_asset(
            principal, "lab-01"
        )

    assert audit.records() == ()


@pytest.mark.parametrize("asset_id", [
    "",
    None,
    "invalid\nasset",
    "x" * 129,
])
def test_invalid_asset(system, asset_id):
    integration, audit, _, _ = system

    with pytest.raises(ValueError):
        integration.view_asset(
            "analyst", asset_id
        )

    assert audit.records() == ()


def test_authorization_failure(system, monkeypatch):
    integration, audit, auth, _ = system

    def fail(*args):
        raise RuntimeError("Internal failure")

    monkeypatch.setattr(auth, "authorize", fail)

    with pytest.raises(RuntimeError):
        integration.authorize(
            "analyst",
            "lab-01",
            Permission.VIEW_ASSET,
        )

    assert audit.records()[0].outcome is AuditOutcome.FAILURE


def test_inventory_failure(system, monkeypatch):
    integration, audit, _, inventory = system

    def fail(*args):
        raise RuntimeError("Internal failure")

    monkeypatch.setattr(inventory, "get_asset", fail)

    with pytest.raises(RuntimeError):
        integration.view_asset(
            "analyst", "lab-01"
        )

    assert audit.records()[0].outcome is AuditOutcome.FAILURE


def test_audit_capacity_blocks_view(system, monkeypatch):
    integration, audit, _, _ = system

    monkeypatch.setattr(audit, "MAX_RECORDS", 0)

    with pytest.raises(AuditUnavailableError):
        integration.view_asset(
            "analyst", "lab-01"
        )

    assert audit.records() == ()


def test_audit_capacity_blocks_authorization(
    system, monkeypatch
):
    integration, audit, _, _ = system

    monkeypatch.setattr(audit, "MAX_RECORDS", 0)

    with pytest.raises(AuditUnavailableError):
        integration.authorize(
            "analyst",
            "lab-01",
            Permission.VIEW_ASSET,
        )


def test_no_duplicate_events(system):
    integration, audit, _, _ = system

    integration.view_asset(
        "analyst", "lab-01"
    )

    assert len(audit.records()) == 1


def test_audit_chain(system):
    integration, audit, _, _ = system

    integration.view_asset("analyst", "lab-01")
    integration.view_asset("unknown", "lab-01")

    assert audit.verify_chain(audit.records())


def test_no_sensitive_payload(system):
    integration, audit, _, _ = system

    integration.view_asset("analyst", "lab-01")

    payload = asdict(audit.records()[0])

    assert set(payload) == {
        "sequence",
        "timestamp",
        "principal_id",
        "asset_id",
        "action",
        "outcome",
        "previous_hash",
        "record_hash",
    }


def test_concurrent_audited_views(system):
    integration, audit, _, _ = system

    def worker(_):
        return integration.view_asset(
            "analyst", "lab-01"
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(100)))

    assert all(asset is not None for asset in results)
    assert len(audit.records()) == 100
    assert audit.verify_chain(audit.records())


def test_mixed_concurrent_outcomes(system):
    integration, audit, _, _ = system

    def worker(i):
        principal = (
            "analyst" if i % 2 == 0 else "unknown"
        )

        return integration.view_asset(
            principal, "lab-01"
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(worker, range(100)))

    records = audit.records()

    assert len(records) == 100

    assert sum(
        r.outcome is AuditOutcome.SUCCESS
        for r in records
    ) == 50

    assert sum(
        r.outcome is AuditOutcome.DENIED
        for r in records
    ) == 50

    assert audit.verify_chain(records)
