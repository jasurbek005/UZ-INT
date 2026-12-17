"""Security tests for audit receipt verification."""

from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor

import pytest

from security.audit.engine import AuditEngine
from security.audit.models import (
    AuditAction,
    AuditOutcome,
)
from security.audit.integration import AuditUnavailableError
from security.audit.verification import verify_audit_receipt


PRINCIPAL = "synthetic-principal"
RESOURCE = "synthetic-resource"
ACTION = AuditAction.BREACH_QUERY
OUTCOME = AuditOutcome.SUCCESS


@pytest.fixture
def environment():
    audit = AuditEngine()

    record = audit.append(
        PRINCIPAL,
        RESOURCE,
        ACTION,
        OUTCOME,
    )

    return audit, record


def verify(audit, record):
    return verify_audit_receipt(
        audit,
        record,
        PRINCIPAL,
        RESOURCE,
        ACTION,
        OUTCOME,
    )


def test_valid_receipt(environment):
    audit, record = environment

    assert verify(audit, record) is None


@pytest.mark.parametrize("invalid", [
    None,
    True,
    {},
    [],
    "invalid",
    object(),
])
def test_invalid_receipt(environment, invalid):
    audit, _ = environment

    with pytest.raises(AuditUnavailableError):
        verify(audit, invalid)


@pytest.mark.parametrize("invalid", [
    None,
    True,
    {},
    object(),
])
def test_invalid_audit_engine(environment, invalid):
    _, record = environment

    with pytest.raises(AuditUnavailableError):
        verify(invalid, record)


@pytest.mark.parametrize("field,value", [
    ("principal_id", "other-principal"),
    ("asset_id", "other-resource"),
    ("action", AuditAction.VIEW_ASSET),
    ("outcome", AuditOutcome.DENIED),
    ("sequence", 0),
    ("sequence", -1),
    ("sequence", 2),
    ("sequence", True),
    ("sequence", "1"),
    ("record_hash", "0" * 64),
    ("previous_hash", "1" * 64),
    ("timestamp", "invalid"),
])
def test_modified_receipt(environment, field, value):
    audit, record = environment

    modified = replace(
        record,
        **{field: value},
    )

    with pytest.raises(AuditUnavailableError):
        verify(audit, modified)


def test_missing_record(environment):
    _, record = environment

    empty_audit = AuditEngine()

    with pytest.raises(AuditUnavailableError):
        verify(empty_audit, record)


def test_corrupted_stored_chain(environment):
    audit, record = environment

    object.__setattr__(
        record,
        "record_hash",
        "0" * 64,
    )

    with pytest.raises(AuditUnavailableError):
        verify(audit, record)


def test_corrupted_previous_record():
    audit = AuditEngine()

    first = audit.append(
        PRINCIPAL,
        RESOURCE,
        ACTION,
        OUTCOME,
    )

    second = audit.append(
        PRINCIPAL,
        RESOURCE,
        ACTION,
        OUTCOME,
    )

    object.__setattr__(
        first,
        "record_hash",
        "1" * 64,
    )

    with pytest.raises(AuditUnavailableError):
        verify(audit, second)


def test_snapshot_failure(environment, monkeypatch):
    audit, record = environment

    def failure():
        raise RuntimeError("Synthetic internal error")

    monkeypatch.setattr(
        audit,
        "records",
        failure,
    )

    with pytest.raises(AuditUnavailableError) as exc:
        verify(audit, record)

    assert "Synthetic internal error" not in str(
        exc.value
    )


@pytest.mark.parametrize("snapshot", [
    None,
    [],
    {},
    "invalid",
])
def test_invalid_snapshot(
    environment,
    monkeypatch,
    snapshot,
):
    audit, record = environment

    monkeypatch.setattr(
        audit,
        "records",
        lambda: snapshot,
    )

    with pytest.raises(AuditUnavailableError):
        verify(audit, record)


def test_receipt_after_later_append(environment):
    audit, record = environment

    audit.append(
        PRINCIPAL,
        RESOURCE,
        ACTION,
        OUTCOME,
    )

    verify(audit, record)


def test_concurrent_receipts():
    audit = AuditEngine()

    def operation(_):
        record = audit.append(
            PRINCIPAL,
            RESOURCE,
            ACTION,
            OUTCOME,
        )

        verify(audit, record)

        return record.sequence

    with ThreadPoolExecutor(max_workers=8) as pool:
        sequences = tuple(
            pool.map(operation, range(100))
        )

    assert len(set(sequences)) == 100

    assert AuditEngine.verify_chain(
        audit.records()
    )
