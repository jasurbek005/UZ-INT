"""Security regression tests for CTI source audit."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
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
    SourceAuthorizationEngine,
    SourceGrant,
    SourcePermission,
)

from core.intelligence.sources.audit import (
    SourceAuditIntegration,
)

from security.audit.engine import AuditEngine

from security.audit.models import (
    AuditAction,
    AuditOutcome,
)

from security.audit.integration import (
    AuditUnavailableError,
)


NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)

PRINCIPAL = "synthetic-analyst"
SOURCE = "synthetic-lab"

VIEW = SourcePermission.VIEW_SOURCE
USE = SourcePermission.USE_OFFLINE_SOURCE
APPROVE = SourcePermission.APPROVE_SOURCE
SUSPEND = SourcePermission.SUSPEND_SOURCE
REVOKE = SourcePermission.REVOKE_SOURCE


def make_system(
    monkeypatch,
    status=SourceStatus.APPROVED,
    permissions=None,
    transport=TransportType.OFFLINE,
    expires_at=None,
):
    category = (
        SourceCategory.LABORATORY
        if transport is TransportType.OFFLINE
        else SourceCategory.BREACH_METADATA
    )

    source = IntelligenceSource(
        SOURCE,
        "Synthetic Source",
        category,
        transport,
        status,
    )

    registry = SourceRegistry((source,))

    grant = SourceGrant(
        principal_id=PRINCIPAL,
        source_id=SOURCE,
        permissions=(
            frozenset(SourcePermission)
            if permissions is None
            else frozenset(permissions)
        ),
        created_at=NOW - timedelta(hours=1),
        expires_at=(
            NOW + timedelta(hours=1)
            if expires_at is None
            else expires_at
        ),
    )

    authorization = SourceAuthorizationEngine(
        registry,
        (grant,),
    )

    monkeypatch.setattr(
        authorization, "_now", lambda: NOW
    )

    audit = AuditEngine()

    integration = SourceAuditIntegration(
        authorization,
        audit,
    )

    return integration, authorization, audit, registry


@pytest.fixture
def system(monkeypatch):
    return make_system(monkeypatch)


@pytest.mark.parametrize("value", [
    None, object(), True, 123, "audit",
])
def test_invalid_audit_dependency(system, value):
    _, authorization, _, _ = system

    with pytest.raises(ValueError):
        SourceAuditIntegration(
            authorization, value
        )


@pytest.mark.parametrize("value", [
    None, object(), True, 123, "authorization",
])
def test_invalid_authorization_dependency(system, value):
    _, _, audit, _ = system

    with pytest.raises(ValueError):
        SourceAuditIntegration(value, audit)


@pytest.mark.parametrize("permission,action,status", [
    (
        VIEW,
        AuditAction.SOURCE_VIEW,
        SourceStatus.APPROVED,
    ),
    (
        USE,
        AuditAction.SOURCE_OFFLINE_USE,
        SourceStatus.APPROVED,
    ),
    (
        APPROVE,
        AuditAction.SOURCE_APPROVAL,
        SourceStatus.PROPOSED,
    ),
    (
        SUSPEND,
        AuditAction.SOURCE_SUSPENSION,
        SourceStatus.APPROVED,
    ),
    (
        REVOKE,
        AuditAction.SOURCE_REVOCATION,
        SourceStatus.APPROVED,
    ),
])
def test_permission_action_mapping(
    monkeypatch, permission, action, status,
):
    integration, _, audit, registry = make_system(
        monkeypatch,
        status=status,
    )

    assert integration.authorize(
        PRINCIPAL, SOURCE, permission
    ) is True

    event, = audit.records()

    assert event.action is action
    assert event.outcome is AuditOutcome.SUCCESS
    assert event.principal_id == PRINCIPAL
    assert event.asset_id == SOURCE

    assert registry.get_source(SOURCE).status is status


@pytest.mark.parametrize("permission", list(SourcePermission))
def test_unauthorized_principal(system, permission):
    integration, _, audit, _ = system

    assert integration.authorize(
        "unknown-principal",
        SOURCE,
        permission,
    ) is False

    event, = audit.records()

    assert event.outcome is AuditOutcome.DENIED


@pytest.mark.parametrize("permission", list(SourcePermission))
def test_unknown_source(system, permission):
    integration, _, audit, _ = system

    assert integration.authorize(
        PRINCIPAL,
        "unknown-source",
        permission,
    ) is False

    assert len(audit.records()) == 1
    assert audit.records()[0].outcome is AuditOutcome.DENIED


@pytest.mark.parametrize("value", [
    None, "", True, 123,
    "invalid\nidentifier",
    "x" * 129,
])
def test_invalid_principal(system, value):
    integration, _, audit, _ = system

    with pytest.raises(ValueError):
        integration.authorize(
            value, SOURCE, VIEW
        )

    assert audit.records() == ()


@pytest.mark.parametrize("value", [
    None, "", True, 123,
    "invalid\nidentifier",
    "x" * 129,
])
def test_invalid_source(system, value):
    integration, _, audit, _ = system

    with pytest.raises(ValueError):
        integration.authorize(
            PRINCIPAL, value, VIEW
        )

    assert audit.records() == ()


@pytest.mark.parametrize("value", [
    None, True, 123, "view_source", object(),
])
def test_invalid_permission(system, value):
    integration, _, audit, _ = system

    with pytest.raises(ValueError):
        integration.authorize(
            PRINCIPAL, SOURCE, value
        )

    assert audit.records() == ()


@pytest.mark.parametrize("value", [
    None, True, 123, "approved", object(),
])
def test_invalid_transition_target(system, value):
    integration, _, audit, _ = system

    with pytest.raises(ValueError):
        integration.authorize_transition(
            PRINCIPAL, SOURCE, value
        )

    assert audit.records() == ()


ALLOWED_TRANSITIONS = {
    (SourceStatus.PROPOSED, SourceStatus.APPROVED),
    (SourceStatus.PROPOSED, SourceStatus.REVOKED),
    (SourceStatus.APPROVED, SourceStatus.SUSPENDED),
    (SourceStatus.APPROVED, SourceStatus.REVOKED),
    (SourceStatus.SUSPENDED, SourceStatus.APPROVED),
    (SourceStatus.SUSPENDED, SourceStatus.REVOKED),
}


@pytest.mark.parametrize("current", list(SourceStatus))
@pytest.mark.parametrize("target", list(SourceStatus))
def test_full_transition_matrix(
    monkeypatch, current, target,
):
    integration, _, audit, registry = make_system(
        monkeypatch,
        status=current,
    )

    expected = (
        current, target
    ) in ALLOWED_TRANSITIONS

    assert integration.authorize_transition(
        PRINCIPAL, SOURCE, target
    ) is expected

    event, = audit.records()

    assert event.outcome is (
        AuditOutcome.SUCCESS
        if expected
        else AuditOutcome.DENIED
    )

    assert registry.get_source(SOURCE).status is current


@pytest.mark.parametrize("permission", [
    APPROVE, SUSPEND, REVOKE,
])
def test_revoked_source_cannot_transition(
    monkeypatch, permission,
):
    integration, _, audit, _ = make_system(
        monkeypatch,
        status=SourceStatus.REVOKED,
    )

    assert not integration.authorize(
        PRINCIPAL, SOURCE, permission
    )

    assert audit.records()[0].outcome is AuditOutcome.DENIED


@pytest.mark.parametrize("transport", [
    TransportType.HTTPS,
    TransportType.TOR,
])
def test_external_approval_blocked(
    monkeypatch, transport,
):
    integration, _, audit, registry = make_system(
        monkeypatch,
        status=SourceStatus.PROPOSED,
        transport=transport,
    )

    assert not integration.authorize(
        PRINCIPAL, SOURCE, APPROVE
    )

    assert not integration.authorize_transition(
        PRINCIPAL, SOURCE, SourceStatus.APPROVED
    )

    assert not registry.external_access_allowed(SOURCE)

    assert all(
        event.outcome is AuditOutcome.DENIED
        for event in audit.records()
    )


def test_expired_grant(monkeypatch):
    integration, _, audit, _ = make_system(
        monkeypatch,
        expires_at=NOW,
    )

    assert not integration.authorize(
        PRINCIPAL, SOURCE, VIEW
    )

    assert audit.records()[0].outcome is AuditOutcome.DENIED


def test_missing_permission(monkeypatch):
    integration, _, audit, _ = make_system(
        monkeypatch,
        permissions={VIEW},
    )

    assert not integration.authorize(
        PRINCIPAL, SOURCE, USE
    )

    assert audit.records()[0].outcome is AuditOutcome.DENIED


def test_clock_failure(system, monkeypatch):
    integration, authorization, audit, _ = system

    def fail():
        raise RuntimeError("Synthetic clock failure")

    monkeypatch.setattr(authorization, "_now", fail)

    assert not integration.authorize(
        PRINCIPAL, SOURCE, VIEW
    )

    assert audit.records()[0].outcome is AuditOutcome.DENIED


def test_policy_failure(system, monkeypatch):
    integration, authorization, audit, _ = system

    def fail(*args):
        raise RuntimeError("Synthetic policy failure")

    monkeypatch.setattr(
        authorization, "authorize", fail
    )

    with pytest.raises(RuntimeError):
        integration.authorize(
            PRINCIPAL, SOURCE, VIEW
        )

    event, = audit.records()

    assert event.outcome is AuditOutcome.FAILURE


@pytest.mark.parametrize("decision", [
    None, 1, 0, "allowed", (), object(),
])
def test_invalid_policy_decision(
    system, monkeypatch, decision,
):
    integration, authorization, audit, _ = system

    monkeypatch.setattr(
        authorization,
        "authorize",
        lambda *args: decision,
    )

    with pytest.raises(RuntimeError):
        integration.authorize(
            PRINCIPAL, SOURCE, VIEW
        )

    event, = audit.records()

    assert event.outcome is AuditOutcome.FAILURE


@pytest.mark.parametrize("principal", [
    PRINCIPAL, "unknown-principal",
])
def test_audit_backend_failure(
    system, monkeypatch, principal,
):
    integration, _, audit, _ = system

    calls = []

    def fail(*args):
        calls.append(args)
        raise RuntimeError("Synthetic audit failure")

    monkeypatch.setattr(audit, "append", fail)

    with pytest.raises(AuditUnavailableError):
        integration.authorize(
            principal, SOURCE, VIEW
        )

    assert len(calls) == 1
    assert audit.records() == ()


def test_policy_and_audit_failure(system, monkeypatch):
    integration, authorization, audit, _ = system

    calls = []

    def policy_failure(*args):
        raise RuntimeError("Policy failure")

    def audit_failure(*args):
        calls.append(args)
        raise RuntimeError("Audit failure")

    monkeypatch.setattr(
        authorization, "authorize", policy_failure
    )

    monkeypatch.setattr(
        audit, "append", audit_failure
    )

    with pytest.raises(AuditUnavailableError):
        integration.authorize(
            PRINCIPAL, SOURCE, VIEW
        )

    assert len(calls) == 1
    assert calls[0][-1] is AuditOutcome.FAILURE


def test_post_effect_audit_failure(system, monkeypatch):
    integration, _, audit, _ = system

    original = audit.append

    def fail_after_append(*args):
        original(*args)
        raise RuntimeError("Post-effect failure")

    monkeypatch.setattr(
        audit, "append", fail_after_append
    )

    with pytest.raises(AuditUnavailableError):
        integration.authorize(
            PRINCIPAL, SOURCE, VIEW
        )

    assert len(audit.records()) == 1
    assert audit.verify_chain(audit.records())


def test_audit_capacity(system, monkeypatch):
    integration, _, audit, _ = system

    monkeypatch.setattr(audit, "MAX_RECORDS", 1)

    assert integration.authorize(
        PRINCIPAL, SOURCE, VIEW
    )

    with pytest.raises(AuditUnavailableError):
        integration.authorize(
            PRINCIPAL, SOURCE, VIEW
        )

    assert len(audit.records()) == 1


def test_concurrent_authorization(system):
    integration, _, audit, _ = system

    def worker(index):
        principal = (
            PRINCIPAL
            if index % 2 == 0
            else "unknown-principal"
        )

        return integration.authorize(
            principal, SOURCE, VIEW
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = tuple(pool.map(worker, range(100)))

    assert results.count(True) == 50
    assert results.count(False) == 50

    records = audit.records()

    assert len(records) == 100
    assert audit.verify_chain(records)

    assert sum(
        record.outcome is AuditOutcome.SUCCESS
        for record in records
    ) == 50


def test_concurrent_capacity(system, monkeypatch):
    integration, _, audit, _ = system

    monkeypatch.setattr(audit, "MAX_RECORDS", 10)

    def worker(_):
        try:
            return integration.authorize(
                PRINCIPAL, SOURCE, VIEW
            )
        except AuditUnavailableError:
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = tuple(pool.map(worker, range(50)))

    assert results.count(True) == 10
    assert results.count(None) == 40

    assert len(audit.records()) == 10
    assert audit.verify_chain(audit.records())


def test_hash_chain_tampering(system):
    integration, _, audit, _ = system

    integration.authorize(
        PRINCIPAL, SOURCE, VIEW
    )

    event, = audit.records()

    tampered = replace(
        event,
        outcome=AuditOutcome.DENIED,
    )

    assert not audit.verify_chain((tampered,))


def test_mixed_legacy_and_source_events(system):
    integration, _, audit, _ = system

    legacy = audit.append(
        PRINCIPAL,
        SOURCE,
        AuditAction.VIEW_ASSET,
        AuditOutcome.SUCCESS,
    )

    integration.authorize(
        PRINCIPAL, SOURCE, VIEW
    )

    records = audit.records()

    assert records[0] == legacy
    assert records[0].action is AuditAction.VIEW_ASSET
    assert records[1].action is AuditAction.SOURCE_VIEW

    assert records[0].asset_id == records[1].asset_id

    assert audit.verify_chain(records)


def test_no_payload_fields(system):
    integration, _, audit, _ = system

    integration.authorize(
        PRINCIPAL, SOURCE, VIEW
    )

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


def test_legacy_action_values():
    expected = {
        "AUTHORIZATION": "authorization",
        "VIEW_ASSET": "view_asset",
        "IMPORT_EVIDENCE": "import_evidence",
        "ANALYZE_EVIDENCE": "analyze_evidence",
        "ASSESS_RISK": "assess_risk",
        "GENERATE_REPORT": "generate_report",
    }

    for name, value in expected.items():
        assert AuditAction[name].value == value
