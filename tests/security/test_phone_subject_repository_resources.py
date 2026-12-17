"""Repository resource failure and exception privacy tests."""

import sqlite3
import traceback

from datetime import datetime, timezone

import pytest

from modules.phone.models import VerificationStatus

from modules.phone.subject_repository import (
    SubjectRepository,
    SubjectRepositoryError,
    RepositoryIntegrityError,
    RepositoryClosedError,
    InvalidSubjectError,
    DuplicateSubjectError,
    SubjectNotFoundError,
    InvalidTransitionError,
)


SID = "synthetic-private-subject"
OID = "synthetic-private-owner"

SECRET = "synthetic-private-diagnostic"

NOW = datetime(
    2026, 1, 1, 12, 0, 0, 123456,
    tzinfo=timezone.utc,
)


@pytest.fixture
def repo():
    repository = SubjectRepository()

    try:
        yield repository
    finally:
        repository.close()


def assert_safe_error(error, expected):
    assert isinstance(error, SubjectRepositoryError)
    assert str(error) == expected

    formatted = "".join(
        traceback.format_exception_only(
            type(error), error
        )
    )

    for forbidden in (
        SID,
        OID,
        SECRET,
        "SELECT ",
        "INSERT ",
        "UPDATE ",
        "phone_subjects",
    ):
        assert forbidden not in str(error)
        assert forbidden not in repr(error)
        assert forbidden not in formatted


# --------------------------------------------------
# Initialization failures
# --------------------------------------------------


@pytest.mark.parametrize(
    "error_type",
    [
        sqlite3.Error,
        sqlite3.OperationalError,
        sqlite3.DatabaseError,
        sqlite3.InterfaceError,
    ],
)
def test_connection_failure(
    monkeypatch, error_type
):
    def broken_connect(*args, **kwargs):
        raise error_type(SECRET)

    monkeypatch.setattr(
        sqlite3,
        "connect",
        broken_connect,
    )

    with pytest.raises(
        RepositoryIntegrityError
    ) as captured:
        SubjectRepository()

    assert_safe_error(
        captured.value,
        "Repository initialization failed",
    )

    assert captured.value.__suppress_context__


@pytest.mark.parametrize(
    "failure_stage",
    ["pragma", "schema"],
)
def test_initialization_failure_closes_connection(
    monkeypatch, failure_stage
):
    class BrokenConnection:

        def __init__(self):
            self.closed = False

        def execute(self, *args):
            if failure_stage == "pragma":
                raise sqlite3.OperationalError(SECRET)

        def executescript(self, *args):
            if failure_stage == "schema":
                raise sqlite3.DatabaseError(SECRET)

        def close(self):
            self.closed = True

    connection = BrokenConnection()

    monkeypatch.setattr(
        sqlite3,
        "connect",
        lambda *args, **kwargs: connection,
    )

    with pytest.raises(
        RepositoryIntegrityError
    ) as captured:
        SubjectRepository()

    assert connection.closed

    assert_safe_error(
        captured.value,
        "Repository initialization failed",
    )


# --------------------------------------------------
# Real repository clock
# --------------------------------------------------


def test_default_clock_is_strict_utc():
    before = datetime.now(timezone.utc)
    actual = SubjectRepository._now()
    after = datetime.now(timezone.utc)

    assert type(actual) is datetime
    assert actual.tzinfo is timezone.utc
    assert actual.fold == 0
    assert before <= actual <= after


def test_verification_uses_repository_clock(repo):
    repo.create_pending(SID, OID)

    before = datetime.now(timezone.utc)
    verified = repo.mark_verified(SID)
    after = datetime.now(timezone.utc)

    assert verified.verification_status is (
        VerificationStatus.VERIFIED
    )

    assert verified.verified_at.tzinfo is timezone.utc
    assert before <= verified.verified_at <= after


# --------------------------------------------------
# Resource lifecycle
# --------------------------------------------------


def test_close_releases_actual_connection(repo):
    connection = repo._conn

    repo.close()

    with pytest.raises(sqlite3.ProgrammingError):
        connection.execute("SELECT 1")

    with pytest.raises(RepositoryClosedError):
        repo.get(SID)


def test_close_failure_is_sanitized(
    repo, monkeypatch
):
    original = repo._conn

    class BrokenClose:

        def close(self):
            raise sqlite3.OperationalError(SECRET)

    with monkeypatch.context() as patch:
        patch.setattr(
            repo,
            "_conn",
            BrokenClose(),
        )

        with pytest.raises(
            RepositoryIntegrityError
        ) as captured:
            repo.close()

        assert_safe_error(
            captured.value,
            "Repository closure failed",
        )

        assert captured.value.__suppress_context__
        assert repo._closed is False

    assert repo._conn is original

    repo.close()

    assert repo._closed is True


def test_repeated_close_does_not_reopen(repo):
    repo.close()
    repo.close()

    with pytest.raises(RepositoryClosedError):
        repo.create_pending(SID, OID)


# --------------------------------------------------
# Public exception privacy
# --------------------------------------------------


def test_invalid_input_error_privacy(repo):
    with pytest.raises(
        InvalidSubjectError
    ) as captured:
        repo.create_pending(
            SECRET + " invalid",
            OID,
        )

    assert_safe_error(
        captured.value,
        "Invalid subject input",
    )


def test_duplicate_error_privacy(repo):
    repo.create_pending(SID, OID)

    with pytest.raises(
        DuplicateSubjectError
    ) as captured:
        repo.create_pending(SID, OID)

    assert_safe_error(
        captured.value,
        "Subject already exists",
    )


@pytest.mark.parametrize(
    "operation",
    ["mark_verified", "revoke"],
)
def test_missing_subject_error_privacy(
    repo, operation
):
    with pytest.raises(
        SubjectNotFoundError
    ) as captured:
        getattr(repo, operation)(SID)

    assert_safe_error(
        captured.value,
        "Subject not found",
    )


@pytest.mark.parametrize(
    "operation",
    ["mark_verified", "revoke"],
)
def test_transition_error_privacy(
    repo, operation
):
    repo.create_pending(SID, OID)
    repo.revoke(SID)

    with pytest.raises(
        InvalidTransitionError
    ) as captured:
        getattr(repo, operation)(SID)

    assert_safe_error(
        captured.value,
        "Invalid subject transition",
    )


def test_closed_error_privacy(repo):
    repo.close()

    with pytest.raises(
        RepositoryClosedError
    ) as captured:
        repo.get(SID)

    assert_safe_error(
        captured.value,
        "Repository is closed",
    )


def test_clock_error_privacy(
    repo, monkeypatch
):
    repo.create_pending(SID, OID)

    def broken_clock():
        raise RuntimeError(SECRET)

    monkeypatch.setattr(
        repo,
        "_now",
        broken_clock,
    )

    with pytest.raises(
        RepositoryIntegrityError
    ) as captured:
        repo.mark_verified(SID)

    assert_safe_error(
        captured.value,
        "Repository clock failure",
    )

    assert captured.value.__suppress_context__


def test_database_error_privacy(repo):
    repo._conn.executescript("""
        CREATE TRIGGER synthetic_private_failure
        BEFORE INSERT ON phone_subjects
        BEGIN
            SELECT RAISE(
                ABORT,
                'synthetic-private-diagnostic'
            );
        END;
    """)

    with pytest.raises(
        RepositoryIntegrityError
    ) as captured:
        repo.create_pending(SID, OID)

    assert_safe_error(
        captured.value,
        "Repository write failed",
    )

    assert captured.value.__suppress_context__
    assert repo.get(SID) is None


# --------------------------------------------------
# Commit failure and transaction rollback
# --------------------------------------------------


@pytest.mark.parametrize(
    "operation,args",
    [
        ("create_pending", (SID, OID)),
        ("mark_verified", (SID,)),
        ("revoke", (SID,)),
    ],
)
def test_commit_failure_rolls_back(
    repo, operation, args
):
    if operation != "create_pending":
        repo.create_pending(SID, OID)

    before = repo.get(SID)

    # Deny the COMMIT operation using SQLite's
    # real authorizer mechanism.
    def authorizer(
        action, arg1, arg2, database, trigger
    ):
        if (
            action == sqlite3.SQLITE_TRANSACTION
            and arg1 == "COMMIT"
        ):
            return sqlite3.SQLITE_DENY

        return sqlite3.SQLITE_OK

    repo._conn.set_authorizer(authorizer)

    try:
        with pytest.raises(
            RepositoryIntegrityError
        ) as captured:
            getattr(repo, operation)(*args)

        assert_safe_error(
            captured.value,
            "Repository write failed",
        )

    finally:
        repo._conn.set_authorizer(None)

    assert not repo._conn.in_transaction
    assert repo.get(SID) == before

    # A subsequent valid operation must work.
    result = getattr(repo, operation)(*args)

    assert repo.get(SID) == result
    assert not repo._conn.in_transaction
