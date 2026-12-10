from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace, FrozenInstanceError
from datetime import datetime, timedelta, timezone
from threading import Barrier
from uuid import UUID, uuid4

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


@pytest.fixture
def engine():
    asset = Asset(
        "lab-01",
        "Ubuntu Lab",
        AssetType.SERVER,
        "lab-admin",
        Criticality.HIGH,
    )

    grant = AuthorizationGrant(
        "analyst-01",
        "lab-01",
        frozenset(Permission),
        datetime.now(timezone.utc) + timedelta(hours=1),
    )

    auth = AuthorizationEngine((grant,))
    inventory = AssetInventory(auth, (asset,))

    return EvidenceEngine(auth, inventory)


def submit(engine, content=b"Laboratory evidence"):
    return engine.import_evidence(
        "analyst-01",
        "lab-01",
        EvidenceType.SECURITY_REPORT,
        content,
    )


def test_concurrent_import(engine):
    with ThreadPoolExecutor(max_workers=16) as pool:
        records = list(pool.map(
            lambda i: submit(engine, str(i).encode()),
            range(100),
        ))

    assert len(records) == 100
    assert len({r.evidence_id for r in records}) == 100
    assert len(engine._records) == 100
    assert all(engine.verify_integrity(r) for r in records)


def test_concurrent_capacity(engine, monkeypatch):
    monkeypatch.setattr(engine, "MAX_RECORDS", 8)

    barrier = Barrier(16)

    def worker(i):
        barrier.wait(timeout=10)

        try:
            return submit(engine, str(i).encode())
        except ValueError as exc:
            assert str(exc) == "Evidence capacity exceeded"
            return None

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(worker, range(16)))

    accepted = [r for r in results if r is not None]

    assert len(accepted) == 8
    assert len(engine._records) == 8


def test_concurrent_read(engine):
    record = submit(engine)

    def worker(_):
        return engine.get_evidence(
            "analyst-01", record.evidence_id
        )

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(worker, range(100)))

    assert all(r == record for r in results)


def test_concurrent_read_write(engine):
    original = submit(engine)

    def worker(i):
        if i % 2:
            return submit(engine, str(i).encode())

        return engine.get_evidence(
            "analyst-01", original.evidence_id
        )

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(worker, range(80)))

    assert len(engine._records) == 41
    assert all(r is not None for r in results)
    assert all(engine.verify_integrity(r) for r in results)


def test_uuid_collision(engine, monkeypatch):
    first = submit(engine)

    monkeypatch.setattr(
        "core.evidence.engine.uuid4",
        lambda: UUID(first.evidence_id),
    )

    with pytest.raises(ValueError, match="collision"):
        submit(engine, b"Different evidence")

    assert len(engine._records) == 1

    assert engine.get_evidence(
        "analyst-01", first.evidence_id
    ) == first


def test_immutable_record(engine):
    record = submit(engine)

    with pytest.raises(FrozenInstanceError):
        record.content = b"Modified"


@pytest.mark.parametrize("value", [
    None,
    123,
    "",
    "unknown",
    "a" * 129,
    "00000000-0000-0000-0000-000000000000",
])
def test_invalid_evidence_id(engine, value):
    assert engine.get_evidence(
        "analyst-01", value
    ) is None


@pytest.mark.parametrize("changes", [
    {"asset_id": "invalid asset"},
    {"submitted_by": "invalid user"},
    {"evidence_type": "invalid"},
    {"evidence_id": "invalid"},
    {"created_at": datetime(2026, 12, 10)},
    {"created_at": None},
    {"size_bytes": True},
    {"size_bytes": -1},
    {"sha256": "invalid"},
    {"sha256": "A" * 64},
    {"content": bytearray(b"test")},
    {"content": b""},
])
def test_invalid_metadata(engine, changes):
    record = submit(engine)
    modified = replace(record, **changes)

    assert not engine.verify_integrity(modified)


def test_maximum_size_allowed(engine):
    record = submit(
        engine,
        b"x" * engine.MAX_EVIDENCE_SIZE,
    )

    assert record.size_bytes == engine.MAX_EVIDENCE_SIZE
    assert engine.verify_integrity(record)


def test_failed_import_preserves_storage(engine):
    original = submit(engine)

    with pytest.raises(ValueError):
        submit(engine, b"")

    assert len(engine._records) == 1
    assert engine._records[original.evidence_id] == original


def test_parallel_unauthorized_reads(engine):
    record = submit(engine)

    def worker(_):
        return engine.get_evidence(
            "unauthorized", record.evidence_id
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(50)))

    assert all(r is None for r in results)


def test_storage_id_mismatch(engine):
    record = submit(engine)

    engine._records[record.evidence_id] = replace(
        record,
        evidence_id=str(uuid4()),
    )

    with pytest.raises(ValueError, match="ID mismatch"):
        engine.get_evidence(
            "analyst-01", record.evidence_id
        )


def test_permission_rechecked_before_insert(engine, monkeypatch):
    original = engine._authorization.authorize
    calls = 0

    def authorize(principal, asset, permission):
        nonlocal calls

        if permission is Permission.IMPORT_EVIDENCE:
            calls += 1

            if calls == 2:
                from core.authorization.models import (
                    AuthorizationDecision,
                )
                return AuthorizationDecision(
                    False, "NO_VALID_GRANT"
                )

        return original(principal, asset, permission)

    monkeypatch.setattr(
        engine._authorization, "authorize", authorize
    )

    with pytest.raises(PermissionError):
        submit(engine)

    assert len(engine._records) == 0
