from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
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
from core.evidence.engine import EvidenceEngine
from core.evidence.models import EvidenceType

from security.audit.engine import AuditEngine
from security.audit.models import AuditAction, AuditOutcome
from security.audit.integration import AuditUnavailableError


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

    evidence = EvidenceEngine(
        auth,
        inventory,
        audit=audit,
    )

    return evidence, audit


def submit(
    evidence,
    content=b"Laboratory evidence",
    principal="analyst",
    asset_id="lab-01",
):
    return evidence.import_evidence(
        principal,
        asset_id,
        EvidenceType.SECURITY_REPORT,
        content,
    )


def test_successful_import(system):
    evidence, audit = system

    record = submit(evidence)

    assert evidence.get_evidence(
        "analyst", record.evidence_id
    ) == record

    event, = audit.records()

    assert event.action is AuditAction.IMPORT_EVIDENCE
    assert event.outcome is AuditOutcome.SUCCESS


def test_denied_import(system):
    evidence, audit = system

    with pytest.raises(PermissionError):
        submit(evidence, principal="unknown")

    assert len(evidence._records) == 0
    assert audit.records()[0].outcome is AuditOutcome.DENIED


def test_cross_asset_denied(system):
    evidence, audit = system

    with pytest.raises(PermissionError):
        submit(evidence, asset_id="lab-02")

    assert len(evidence._records) == 0
    assert audit.records()[0].outcome is AuditOutcome.DENIED


@pytest.mark.parametrize("content", [
    b"",
    None,
    "invalid",
    123,
    bytearray(b"test"),
])
def test_invalid_content(system, content):
    evidence, audit = system

    with pytest.raises(ValueError):
        submit(evidence, content)

    assert len(evidence._records) == 0
    assert audit.records()[0].outcome is AuditOutcome.FAILURE


def test_invalid_evidence_type(system):
    evidence, audit = system

    with pytest.raises(ValueError):
        evidence.import_evidence(
            "analyst",
            "lab-01",
            "invalid",
            b"test",
        )

    assert len(evidence._records) == 0
    assert audit.records()[0].outcome is AuditOutcome.FAILURE


def test_oversized_content(system):
    evidence, audit = system

    with pytest.raises(ValueError):
        submit(
            evidence,
            b"x" * (evidence.MAX_EVIDENCE_SIZE + 1),
        )

    assert len(evidence._records) == 0
    assert audit.records()[0].outcome is AuditOutcome.FAILURE


def test_audit_capacity_rollback(system, monkeypatch):
    evidence, audit = system

    monkeypatch.setattr(audit, "MAX_RECORDS", 0)

    with pytest.raises(AuditUnavailableError):
        submit(evidence)

    assert len(evidence._records) == 0
    assert audit.records() == ()


def test_audit_failure_rollback(system, monkeypatch):
    evidence, audit = system

    def fail(*args):
        raise RuntimeError("Audit unavailable")

    monkeypatch.setattr(audit, "append", fail)

    with pytest.raises(AuditUnavailableError):
        submit(evidence)

    assert len(evidence._records) == 0


def test_existing_evidence_preserved(system, monkeypatch):
    evidence, audit = system

    original = submit(evidence)

    monkeypatch.setattr(audit, "MAX_RECORDS", 1)

    with pytest.raises(AuditUnavailableError):
        submit(evidence, b"Second evidence")

    assert len(evidence._records) == 1
    assert evidence.get_evidence(
        "analyst", original.evidence_id
    ) == original

    assert len(audit.records()) == 1


def test_evidence_capacity_failure(system, monkeypatch):
    evidence, audit = system

    monkeypatch.setattr(evidence, "MAX_RECORDS", 1)

    submit(evidence)

    with pytest.raises(ValueError):
        submit(evidence)

    assert len(evidence._records) == 1

    assert tuple(
        event.outcome for event in audit.records()
    ) == (
        AuditOutcome.SUCCESS,
        AuditOutcome.FAILURE,
    )


def test_no_sensitive_content(system):
    evidence, audit = system

    submit(evidence, b"synthetic-confidential-payload")

    payload = asdict(audit.records()[0])

    assert "content" not in payload
    assert "synthetic-confidential-payload" not in str(payload)


def test_single_event_per_import(system):
    evidence, audit = system

    submit(evidence)

    assert len(audit.records()) == 1


def test_concurrent_import(system):
    evidence, audit = system

    with ThreadPoolExecutor(max_workers=8) as pool:
        records = list(pool.map(
            lambda i: submit(evidence, str(i).encode()),
            range(50),
        ))

    assert len(records) == 50
    assert len(evidence._records) == 50
    assert len(audit.records()) == 50

    assert all(
        evidence.verify_integrity(record)
        for record in records
    )

    assert audit.verify_chain(audit.records())


def test_concurrent_audit_capacity(system, monkeypatch):
    evidence, audit = system

    monkeypatch.setattr(audit, "MAX_RECORDS", 10)

    def worker(i):
        try:
            return submit(evidence, str(i).encode())
        except AuditUnavailableError:
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(50)))

    accepted = [r for r in results if r is not None]

    assert len(accepted) == 10
    assert len(evidence._records) == 10
    assert len(audit.records()) == 10
    assert audit.verify_chain(audit.records())


def test_invalid_identifier(system):
    evidence, audit = system

    with pytest.raises(ValueError):
        submit(evidence, principal="invalid\nprincipal")

    assert len(evidence._records) == 0
    assert audit.records() == ()


def test_denial_when_audit_unavailable(system, monkeypatch):
    evidence, audit = system

    monkeypatch.setattr(audit, "MAX_RECORDS", 0)

    with pytest.raises(AuditUnavailableError):
        submit(evidence, principal="unknown")

    assert len(evidence._records) == 0


def test_mixed_outcomes_chain(system):
    evidence, audit = system

    submit(evidence)

    with pytest.raises(PermissionError):
        submit(evidence, principal="unknown")

    with pytest.raises(ValueError):
        submit(evidence, b"")

    assert len(evidence._records) == 1
    assert len(audit.records()) == 3
    assert audit.verify_chain(audit.records())
