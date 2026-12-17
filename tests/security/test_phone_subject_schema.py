"""Permanent SQLite subject schema security tests."""

import sqlite3

import pytest

from modules.phone.subject_schema import (
    SUBJECT_SCHEMA,
    SUBJECT_SCHEMA_VERSION,
)


SID = "subject-001"
OID = "owner-001"

STAMP = "2026-01-01T12:00:00.123456+00:00"
STAMP2 = "2026-01-02T12:00:00.654321+00:00"

INSERT = """
INSERT INTO phone_subjects (
    subject_id,
    owner_id,
    verification_status,
    verified_at
)
VALUES (?, ?, ?, ?)
"""


@pytest.fixture
def db():
    conn = sqlite3.connect(":memory:")

    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.executescript(SUBJECT_SCHEMA)

        yield conn

    finally:
        conn.close()


def snapshot(db):
    return db.execute(
        "SELECT * FROM phone_subjects "
        "ORDER BY subject_id"
    ).fetchall()


def create_pending(db):
    with db:
        db.execute(
            INSERT,
            (SID, OID, "pending", None),
        )


def verify(db):
    with db:
        db.execute(
            """
            UPDATE phone_subjects
            SET verification_status = ?,
                verified_at = ?
            WHERE subject_id = ?
            """,
            ("verified", STAMP, SID),
        )


def revoke(db):
    with db:
        db.execute(
            """
            UPDATE phone_subjects
            SET verification_status = ?
            WHERE subject_id = ?
            """,
            ("revoked", SID),
        )


def reject(db, sql, params=()):
    before = snapshot(db)

    with pytest.raises(sqlite3.IntegrityError):
        with db:
            db.execute(sql, params)

    assert snapshot(db) == before
    assert not db.in_transaction


def test_schema_version():
    assert SUBJECT_SCHEMA_VERSION == 1


def test_initial_database_empty(db):
    assert snapshot(db) == []


def test_database_integrity(db):
    assert db.execute(
        "PRAGMA integrity_check"
    ).fetchone() == ("ok",)


def test_strict_table(db):
    tables = db.execute(
        "PRAGMA table_list"
    ).fetchall()

    table = next(
        row for row in tables
        if row[1] == "phone_subjects"
    )

    assert table[5] == 1


def test_schema_columns(db):
    columns = db.execute(
        "PRAGMA table_info(phone_subjects)"
    ).fetchall()

    assert [row[1] for row in columns] == [
        "subject_id",
        "owner_id",
        "verification_status",
        "verified_at",
    ]

    assert all(row[2] == "TEXT" for row in columns)
    assert columns[0][5] == 1
    assert all(row[3] == 1 for row in columns[:3])


def test_required_security_triggers(db):
    rows = db.execute(
        """
        SELECT name FROM sqlite_master
        WHERE type = ?
        """,
        ("trigger",),
    ).fetchall()

    assert {row[0] for row in rows} == {
        "phone_subjects_insert_guard",
        "phone_subjects_duplicate_guard",
        "phone_subjects_update_guard",
    }


def test_valid_pending_insertion(db):
    create_pending(db)

    assert snapshot(db) == [
        (SID, OID, "pending", None)
    ]


INVALID_SQL_IDENTIFIERS = [
    None,
    "",
    "a" * 129,
    "invalid id",
    "invalid/id",
    "invalid\\id",
    "invalid\x00id",
    "invalid\nid",
    "invalid'id",
    "invalid;id",
    "субъект",
    b"binary-id",
]


@pytest.mark.parametrize(
    "invalid", INVALID_SQL_IDENTIFIERS
)
@pytest.mark.parametrize(
    "field", ["subject_id", "owner_id"]
)
def test_invalid_database_identifier(
    db, invalid, field
):
    subject_id = SID
    owner_id = OID

    if field == "subject_id":
        subject_id = invalid
    else:
        owner_id = invalid

    reject(
        db,
        INSERT,
        (subject_id, owner_id, "pending", None),
    )


@pytest.mark.parametrize(
    "identifier",
    [
        "a",
        "a" * 128,
        "ABC-xyz_123.test",
        "0",
        "_",
        "-",
        ".",
    ],
)
def test_valid_identifier_boundaries(
    db, identifier
):
    with db:
        db.execute(
            INSERT,
            (identifier, identifier, "pending", None),
        )

    assert snapshot(db) == [
        (identifier, identifier, "pending", None)
    ]


@pytest.mark.parametrize(
    "status,stamp",
    [
        ("verified", STAMP),
        ("verified", None),
        ("revoked", STAMP),
        ("revoked", None),
        ("pending", STAMP),
        ("unknown", None),
        ("PENDING", None),
        ("", None),
        (None, None),
        (b"pending", None),
    ],
)
def test_invalid_initial_state(
    db, status, stamp
):
    reject(
        db,
        INSERT,
        (SID, OID, status, stamp),
    )


@pytest.mark.parametrize(
    "modifier",
    [
        "",
        "OR REPLACE",
        "OR IGNORE",
        "OR FAIL",
        "OR ABORT",
        "OR ROLLBACK",
    ],
)
@pytest.mark.parametrize(
    "state",
    ["pending", "verified", "revoked"],
)
def test_duplicate_conflict_policy(
    db, modifier, state
):
    create_pending(db)

    if state == "verified":
        verify(db)
    elif state == "revoked":
        revoke(db)

    sql = INSERT.replace(
        "INSERT INTO",
        f"INSERT {modifier} INTO",
    )

    reject(
        db,
        sql,
        (SID, "replacement-owner", "pending", None),
    )


@pytest.mark.parametrize(
    "state",
    ["pending", "verified", "revoked"],
)
@pytest.mark.parametrize(
    "field,value",
    [
        ("subject_id", "replacement-subject"),
        ("owner_id", "replacement-owner"),
    ],
)
def test_immutable_identity(
    db, state, field, value
):
    create_pending(db)

    if state == "verified":
        verify(db)
    elif state == "revoked":
        revoke(db)

    reject(
        db,
        f"UPDATE phone_subjects SET {field} = ? "
        "WHERE subject_id = ?",
        (value, SID),
    )


@pytest.mark.parametrize(
    "stamp",
    [
        None,
        "",
        "invalid-time",
        "2026-01-01",
        "2026-01-01T12:00:00+00:00",
        "2026-01-01T12:00:00.123456Z",
        "2026-01-01T12:00:00.123456+01:00",
        "2026-01-01T12:00:00.123456-00:00",
        "2026-01-01 12:00:00.123456+00:00",
        STAMP + "\x00",
        STAMP + " ",
        STAMP.encode(),
    ],
)
def test_invalid_timestamp_structure(db, stamp):
    create_pending(db)

    reject(
        db,
        """
        UPDATE phone_subjects
        SET verification_status = ?,
            verified_at = ?
        WHERE subject_id = ?
        """,
        ("verified", stamp, SID),
    )


def test_valid_verification(db):
    create_pending(db)
    verify(db)

    assert snapshot(db) == [
        (SID, OID, "verified", STAMP)
    ]


def test_pending_revocation(db):
    create_pending(db)
    revoke(db)

    assert snapshot(db) == [
        (SID, OID, "revoked", None)
    ]


def test_verified_revocation(db):
    create_pending(db)
    verify(db)
    revoke(db)

    assert snapshot(db) == [
        (SID, OID, "revoked", STAMP)
    ]


@pytest.mark.parametrize(
    "state,status,stamp",
    [
        ("pending", "pending", None),
        ("pending", "revoked", STAMP),
        ("verified", "pending", None),
        ("verified", "verified", STAMP),
        ("verified", "verified", STAMP2),
        ("verified", "revoked", None),
        ("verified", "revoked", STAMP2),
        ("revoked_pending", "pending", None),
        ("revoked_pending", "verified", STAMP),
        ("revoked_pending", "revoked", None),
        ("revoked_verified", "pending", None),
        ("revoked_verified", "verified", STAMP),
        ("revoked_verified", "revoked", STAMP),
        ("revoked_verified", "revoked", STAMP2),
    ],
)
def test_prohibited_lifecycle_transition(
    db, state, status, stamp
):
    create_pending(db)

    if state in ("verified", "revoked_verified"):
        verify(db)

    if state.startswith("revoked"):
        revoke(db)

    reject(
        db,
        """
        UPDATE phone_subjects
        SET verification_status = ?,
            verified_at = ?
        WHERE subject_id = ?
        """,
        (status, stamp, SID),
    )


def test_upsert_cannot_replace_subject(db):
    create_pending(db)

    reject(
        db,
        INSERT + """
        ON CONFLICT(subject_id)
        DO UPDATE SET owner_id = excluded.owner_id
        """,
        (SID, "replacement-owner", "pending", None),
    )


def test_failed_transaction_rolls_back(db):
    create_pending(db)

    before = snapshot(db)

    with pytest.raises(sqlite3.IntegrityError):
        with db:
            db.execute(
                INSERT,
                ("subject-002", OID, "pending", None),
            )

            db.execute(
                INSERT,
                (SID, "other-owner", "pending", None),
            )

    assert snapshot(db) == before
    assert not db.in_transaction


def test_failed_transition_rolls_back(db):
    create_pending(db)

    before = snapshot(db)

    with pytest.raises(sqlite3.IntegrityError):
        with db:
            db.execute(
                """
                UPDATE phone_subjects
                SET verification_status = ?,
                    verified_at = ?
                WHERE subject_id = ?
                """,
                ("verified", STAMP, SID),
            )

            db.execute(
                """
                UPDATE phone_subjects
                SET owner_id = ?
                WHERE subject_id = ?
                """,
                ("replacement-owner", SID),
            )

    assert snapshot(db) == before
    assert not db.in_transaction
