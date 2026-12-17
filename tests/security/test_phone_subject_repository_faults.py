"""Fault injection tests for the offline subject repository."""

import sqlite3

from datetime import (
    datetime,
    timedelta,
    timezone,
)

import pytest

from modules.phone.models import (
    VerificationStatus,
)

from modules.phone.subject_repository import (
    SubjectRepository,
    RepositoryIntegrityError,
)


SID = "subject-001"
OID = "owner-001"

NOW = datetime(
    2026, 1, 1, 12, 0, 0, 123456,
    tzinfo=timezone.utc,
)

STAMP = NOW.isoformat(timespec="microseconds")


@pytest.fixture
def repo(monkeypatch):
    monkeypatch.setattr(
        SubjectRepository,
        "_now",
        staticmethod(lambda: NOW),
    )

    repository = SubjectRepository()

    try:
        yield repository
    finally:
        repository.close()


def snapshot(repo):
    return repo._conn.execute(
        "SELECT * FROM phone_subjects "
        "ORDER BY subject_id"
    ).fetchall()


# --------------------------------------------------
# Clock validation
# --------------------------------------------------


INVALID_CLOCKS = [
    None,
    True,
    False,
    123,
    1.5,
    "2026-01-01",
    NOW.replace(tzinfo=None),
    NOW.replace(fold=1),
    NOW.astimezone(
        timezone(timedelta(hours=5))
    ),
    NOW.astimezone(
        timezone(timedelta(hours=-5))
    ),
]


@pytest.mark.parametrize(
    "invalid_clock", INVALID_CLOCKS
)
def test_invalid_clock_preserves_pending(
    repo, monkeypatch, invalid_clock
):
    original = repo.create_pending(SID, OID)
    before = snapshot(repo)

    monkeypatch.setattr(
        repo,
        "_now",
        lambda: invalid_clock,
    )

    with pytest.raises(RepositoryIntegrityError):
        repo.mark_verified(SID)

    assert snapshot(repo) == before
    assert repo.get(SID) == original
    assert not repo._conn.in_transaction


@pytest.mark.parametrize(
    "error_type",
    [
        TypeError,
        ValueError,
        OverflowError,
        OSError,
        RuntimeError,
    ],
)
def test_clock_exception_preserves_state(
    repo, monkeypatch, error_type
):
    original = repo.create_pending(SID, OID)
    before = snapshot(repo)

    def broken_clock():
        raise error_type("synthetic-clock-failure")

    monkeypatch.setattr(
        repo,
        "_now",
        broken_clock,
    )

    with pytest.raises(
        RepositoryIntegrityError,
        match="^Repository clock failure$",
    ):
        repo.mark_verified(SID)

    assert snapshot(repo) == before
    assert repo.get(SID) == original
    assert not repo._conn.in_transaction


def test_clock_rollback_during_verification(
    repo, monkeypatch
):
    original = repo.create_pending(SID, OID)
    before = snapshot(repo)

    clock_values = iter([
        NOW,
        NOW - timedelta(seconds=1),
    ])

    monkeypatch.setattr(
        repo,
        "_now",
        lambda: next(clock_values),
    )

    with pytest.raises(RepositoryIntegrityError):
        repo.mark_verified(SID)

    assert snapshot(repo) == before
    assert repo.get(SID) == original
    assert not repo._conn.in_transaction


@pytest.mark.parametrize(
    "operation",
    ["get", "mark_verified", "revoke"],
)
def test_existing_future_timestamp_rejected(
    repo, monkeypatch, operation
):
    repo.create_pending(SID, OID)
    repo.mark_verified(SID)

    before = snapshot(repo)

    monkeypatch.setattr(
        repo,
        "_now",
        lambda: NOW - timedelta(seconds=1),
    )

    with pytest.raises(RepositoryIntegrityError):
        getattr(repo, operation)(SID)

    assert snapshot(repo) == before
    assert not repo._conn.in_transaction


# --------------------------------------------------
# Corrupted record reconstruction
# --------------------------------------------------


CORRUPTED_ROWS = [
    (),
    (SID, OID),
    (SID, OID, "pending"),
    (SID, OID, "pending", None, "extra"),
    (None, OID, "pending", None),
    (SID, None, "pending", None),
    ("invalid id", OID, "pending", None),
    (SID, "invalid owner", "pending", None),
    (SID, OID, "unknown", None),
    (SID, OID, "PENDING", None),
    (SID, OID, None, None),
    (SID, OID, "pending", STAMP),
    (SID, OID, "verified", None),
    (SID, OID, "verified", 123),
    (SID, OID, "verified", b"invalid"),
    (SID, OID, "verified", "invalid"),
    (
        SID, OID, "verified",
        "2026-02-30T12:00:00.123456+00:00",
    ),
    (
        SID, OID, "verified",
        "2026-01-01T25:00:00.123456+00:00",
    ),
    (
        SID, OID, "verified",
        "2026-01-01T12:00:00.123456Z",
    ),
    (
        SID, OID, "verified",
        "2026-01-01T12:00:00+00:00",
    ),
    (
        SID, OID, "verified",
        "2026-01-01 12:00:00.123456+00:00",
    ),
    (
        SID, OID, "verified",
        "2026-01-01T12:00:00.123456+05:00",
    ),
    (
        SID, OID, "verified",
        "2026-01-01T12:00:00.123456-00:00",
    ),
    (
        SID, OID, "verified",
        "2027-01-01T12:00:00.123456+00:00",
    ),
    (
        SID, OID, "revoked",
        "2027-01-01T12:00:00.123456+00:00",
    ),
]


@pytest.mark.parametrize(
    "row", CORRUPTED_ROWS
)
def test_corrupted_row_rejected(repo, row):
    with pytest.raises(RepositoryIntegrityError):
        repo._decode_row(row)


@pytest.mark.parametrize(
    "stamp",
    [
        "2026-02-30T12:00:00.123456+00:00",
        "2026-13-01T12:00:00.123456+00:00",
        "2026-01-01T25:00:00.123456+00:00",
        "2026-01-01T12:60:00.123456+00:00",
        "2027-01-01T12:00:00.123456+00:00",
    ],
)
def test_database_semantic_corruption(
    repo, stamp
):
    repo.create_pending(SID, OID)

    # Intentional synthetic fault injection:
    # structurally valid but semantically invalid time.
    with repo._conn:
        repo._conn.execute(
            """
            UPDATE phone_subjects
            SET verification_status = ?,
                verified_at = ?
            WHERE subject_id = ?
            """,
            ("verified", stamp, SID),
        )

    before = snapshot(repo)

    with pytest.raises(RepositoryIntegrityError):
        repo.get(SID)

    with pytest.raises(RepositoryIntegrityError):
        repo.revoke(SID)

    assert snapshot(repo) == before
    assert not repo._conn.in_transaction


# --------------------------------------------------
# Database read and write failures
# --------------------------------------------------


def test_missing_table_read_failure(repo):
    with repo._conn:
        repo._conn.execute(
            "DROP TABLE phone_subjects"
        )

    with pytest.raises(
        RepositoryIntegrityError,
        match="^Repository read failed$",
    ):
        repo.get(SID)


@pytest.mark.parametrize(
    "operation,args",
    [
        ("create_pending", (SID, OID)),
        ("mark_verified", (SID,)),
        ("revoke", (SID,)),
    ],
)
def test_database_failure_is_not_success(
    repo, operation, args
):
    with repo._conn:
        repo._conn.execute(
            "DROP TABLE phone_subjects"
        )

    with pytest.raises(RepositoryIntegrityError):
        getattr(repo, operation)(*args)

    assert not repo._conn.in_transaction


def test_insert_failure_rolls_back(repo):
    before = snapshot(repo)

    repo._conn.executescript("""
        CREATE TRIGGER synthetic_insert_failure
        BEFORE INSERT ON phone_subjects
        BEGIN
            SELECT RAISE(
                ABORT,
                'synthetic-insert-failure'
            );
        END;
    """)

    with pytest.raises(
        RepositoryIntegrityError,
        match="^Repository write failed$",
    ):
        repo.create_pending(SID, OID)

    assert snapshot(repo) == before
    assert not repo._conn.in_transaction


@pytest.mark.parametrize(
    "operation",
    ["mark_verified", "revoke"],
)
def test_update_failure_rolls_back(
    repo, operation
):
    original = repo.create_pending(SID, OID)
    before = snapshot(repo)

    repo._conn.executescript("""
        CREATE TRIGGER synthetic_update_failure
        BEFORE UPDATE ON phone_subjects
        BEGIN
            SELECT RAISE(
                ABORT,
                'synthetic-update-failure'
            );
        END;
    """)

    with pytest.raises(
        RepositoryIntegrityError,
        match="^Repository write failed$",
    ):
        getattr(repo, operation)(SID)

    assert snapshot(repo) == before
    assert repo.get(SID) == original
    assert not repo._conn.in_transaction


@pytest.mark.parametrize(
    "operation",
    ["mark_verified", "revoke"],
)
def test_zero_row_update_is_rejected(
    repo, operation
):
    original = repo.create_pending(SID, OID)
    before = snapshot(repo)

    repo._conn.executescript("""
        CREATE TRIGGER synthetic_ignored_update
        BEFORE UPDATE ON phone_subjects
        BEGIN
            SELECT RAISE(IGNORE);
        END;
    """)

    with pytest.raises(
        RepositoryIntegrityError,
        match="^Repository transition failed$",
    ):
        getattr(repo, operation)(SID)

    assert snapshot(repo) == before
    assert repo.get(SID) == original
    assert not repo._conn.in_transaction


# --------------------------------------------------
# Post-write verification failures
# --------------------------------------------------


@pytest.mark.parametrize(
    "operation,args",
    [
        ("create_pending", (SID, OID)),
        ("mark_verified", (SID,)),
        ("revoke", (SID,)),
    ],
)
def test_post_write_mismatch_rolls_back(
    repo, monkeypatch, operation, args
):
    if operation != "create_pending":
        repo.create_pending(SID, OID)

    before = snapshot(repo)
    original_get = repo.get
    calls = 0

    def corrupted_readback(subject_id):
        nonlocal calls
        calls += 1

        if calls == 2:
            return None

        return original_get(subject_id)

    monkeypatch.setattr(
        repo,
        "get",
        corrupted_readback,
    )

    with pytest.raises(
        RepositoryIntegrityError,
        match="^Repository write verification failed$",
    ):
        getattr(repo, operation)(*args)

    assert calls == 2
    assert snapshot(repo) == before
    assert not repo._conn.in_transaction


def test_subject_identity_mismatch(
    repo, monkeypatch
):
    repo.create_pending(SID, OID)

    other = repo.create_pending(
        "subject-002", "owner-002"
    )

    monkeypatch.setattr(
        repo,
        "_decode_row",
        lambda row: other,
    )

    with pytest.raises(
        RepositoryIntegrityError,
        match="^Stored subject integrity failure$",
    ):
        repo.get(SID)


def test_repository_recovers_after_failed_write(
    repo
):
    original = repo.create_pending(SID, OID)

    repo._conn.executescript("""
        CREATE TRIGGER synthetic_temporary_failure
        BEFORE UPDATE ON phone_subjects
        BEGIN
            SELECT RAISE(ABORT, 'temporary-failure');
        END;
    """)

    with pytest.raises(RepositoryIntegrityError):
        repo.mark_verified(SID)

    assert repo.get(SID) == original
    assert not repo._conn.in_transaction

    repo._conn.execute(
        "DROP TRIGGER synthetic_temporary_failure"
    )

    verified = repo.mark_verified(SID)

    assert verified.verification_status is (
        VerificationStatus.VERIFIED
    )

    assert repo.get(SID) == verified
    assert not repo._conn.in_transaction
