from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor

import pytest

from security.audit.engine import AuditEngine
from security.audit.models import AuditAction, AuditOutcome


@pytest.fixture
def engine():
    return AuditEngine()


def append_record(engine):
    return engine.append(
        "analyst-01",
        "lab-01",
        AuditAction.VIEW_ASSET,
        AuditOutcome.SUCCESS,
    )


def test_empty_chain(engine):
    assert engine.verify_chain(engine.records())


def test_append(engine):
    record = append_record(engine)

    assert record.sequence == 1
    assert len(record.record_hash) == 64
    assert record.previous_hash == engine.GENESIS_HASH


def test_hash_chain(engine):
    first = append_record(engine)
    second = append_record(engine)

    assert second.previous_hash == first.record_hash
    assert engine.verify_chain(engine.records())


def test_modified_principal(engine):
    record = append_record(engine)

    modified = replace(
        record,
        principal_id="other-user",
    )

    assert not engine.verify_chain((modified,))


def test_modified_outcome(engine):
    record = append_record(engine)

    modified = replace(
        record,
        outcome=AuditOutcome.DENIED,
    )

    assert not engine.verify_chain((modified,))


def test_modified_hash(engine):
    record = append_record(engine)

    modified = replace(
        record,
        record_hash="0" * 64,
    )

    assert not engine.verify_chain((modified,))


def test_removed_first_record(engine):
    append_record(engine)
    append_record(engine)

    assert not engine.verify_chain(
        engine.records()[1:]
    )


def test_removed_middle_record(engine):
    for _ in range(3):
        append_record(engine)

    records = engine.records()

    assert not engine.verify_chain(
        (records[0], records[2])
    )


def test_reordered_records(engine):
    append_record(engine)
    append_record(engine)

    assert not engine.verify_chain(
        tuple(reversed(engine.records()))
    )


@pytest.mark.parametrize("principal", [
    "",
    None,
    123,
    "invalid\nuser",
    "x" * 129,
])
def test_invalid_principal(engine, principal):
    with pytest.raises(ValueError):
        engine.append(
            principal,
            "lab-01",
            AuditAction.VIEW_ASSET,
            AuditOutcome.SUCCESS,
        )


def test_invalid_asset(engine):
    with pytest.raises(ValueError):
        engine.append(
            "analyst-01",
            "",
            AuditAction.VIEW_ASSET,
            AuditOutcome.SUCCESS,
        )


def test_invalid_action(engine):
    with pytest.raises(ValueError):
        engine.append(
            "analyst-01",
            "lab-01",
            "invalid",
            AuditOutcome.SUCCESS,
        )


def test_invalid_outcome(engine):
    with pytest.raises(ValueError):
        engine.append(
            "analyst-01",
            "lab-01",
            AuditAction.VIEW_ASSET,
            "invalid",
        )


def test_denied_event(engine):
    record = engine.append(
        "analyst-01",
        "lab-02",
        AuditAction.AUTHORIZATION,
        AuditOutcome.DENIED,
    )

    assert record.outcome == AuditOutcome.DENIED
    assert engine.verify_chain(engine.records())


def test_capacity_limit(engine, monkeypatch):
    monkeypatch.setattr(engine, "MAX_RECORDS", 1)

    append_record(engine)

    with pytest.raises(ValueError):
        append_record(engine)


def test_concurrent_append(engine):
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(
            lambda _: append_record(engine),
            range(100),
        ))

    records = engine.records()

    assert len(records) == 100
    assert engine.verify_chain(records)
