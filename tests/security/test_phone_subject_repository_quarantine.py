"""Compound failure and repository quarantine security tests."""

import sqlite3
import traceback

import pytest

from modules.phone.models import VerificationStatus

from modules.phone.subject_repository import (
    SubjectRepository,
    RepositoryIntegrityError,
    RepositoryClosedError,
)


SID = "synthetic-subject-001"
OID = "synthetic-owner-001"

SECRET = "synthetic-private-diagnostic"

OPERATIONS = [
    ("create_pending", (SID, OID)),
    ("mark_verified", (SID,)),
    ("revoke", (SID,)),
]


@pytest.fixture
def repo():
    repository = SubjectRepository()

    try:
        yield repository
    finally:
        repository.close()


def assert_safe_error(error, expected):
    assert str(error) == expected

    formatted = "".join(
        traceback.format_exception(
            type(error),
            error,
            error.__traceback__,
        )
    )

    assert SECRET not in str(error)
    assert SECRET not in repr(error)

    # Check exception-only rendering separately.
    # Full tracebacks can contain source code.
    exception_only = "".join(
        traceback.format_exception_only(
            type(error), error
        )
    )

    assert SECRET not in exception_only
    assert isinstance(formatted, str)


def assert_access_blocked(repository):
    operations = [
        ("get", (SID,)),
        ("get", ("missing-subject",)),
        ("create_pending", (SID, OID)),
        (
            "create_pending",
            ("another-subject", OID),
        ),
        ("mark_verified", (SID,)),
        ("revoke", (SID,)),
    ]

    for operation, args in operations:
        with pytest.raises(
            RepositoryClosedError,
            match="^Repository is closed$",
        ):
            getattr(repository, operation)(*args)


def deny_transactions(*denied):
    def authorizer(
        action, arg1, arg2, database, trigger
    ):
        if (
            action == sqlite3.SQLITE_TRANSACTION
            and arg1 in denied
        ):
            return sqlite3.SQLITE_DENY

        return sqlite3.SQLITE_OK

    return authorizer


# --------------------------------------------------
# F2-001: Compound initialization failure
# --------------------------------------------------


@pytest.mark.parametrize(
    "failure_stage",
    ["pragma", "schema"],
)
def test_initialization_and_cleanup_failure(
    monkeypatch, failure_stage
):
    class BrokenConnection:

        def __init__(self):
            self.close_attempts = 0

        def execute(self, *args):
            if failure_stage == "pragma":
                raise sqlite3.OperationalError(
                    SECRET
                )

        def executescript(self, *args):
            if failure_stage == "schema":
                raise sqlite3.DatabaseError(
                    SECRET
                )

        def close(self):
            self.close_attempts += 1

            raise sqlite3.OperationalError(
                SECRET
            )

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

    assert_safe_error(
        captured.value,
        "Repository initialization failed",
    )

    assert connection.close_attempts == 1
    assert captured.value.__suppress_context__


# --------------------------------------------------
# F2-002 and F2-003:
# Commit and rollback failure
# --------------------------------------------------


@pytest.mark.parametrize(
    "operation,args",
    OPERATIONS,
)
def test_commit_and_rollback_failure_quarantines(
    repo, operation, args
):
    if operation != "create_pending":
        repo.create_pending(SID, OID)

    connection = repo._conn

    connection.set_authorizer(
        deny_transactions(
            "COMMIT",
            "ROLLBACK",
        )
    )

    with pytest.raises(
        RepositoryIntegrityError
    ) as captured:
        getattr(repo, operation)(*args)

    assert_safe_error(
        captured.value,
        "Repository write failed",
    )

    assert repo._quarantined is True
    assert repo._closed is True

    assert_access_blocked(repo)

    with pytest.raises(sqlite3.ProgrammingError):
        connection.execute("SELECT 1")

    repo.close()
    repo.close()

    assert_access_blocked(repo)


# --------------------------------------------------
# Rollback failure after an operation-level error
# --------------------------------------------------


@pytest.mark.parametrize(
    "operation,args",
    OPERATIONS,
)
def test_operation_error_and_rollback_failure(
    repo, monkeypatch, operation, args
):
    if operation != "create_pending":
        repo.create_pending(SID, OID)

    original_get = repo.get
    calls = 0

    def mismatched_readback(subject_id):
        nonlocal calls
        calls += 1

        if calls == 2:
            return None

        return original_get(subject_id)

    repo._conn.set_authorizer(
        deny_transactions("ROLLBACK")
    )

    with monkeypatch.context() as patch:
        patch.setattr(
            repo,
            "get",
            mismatched_readback,
        )

        with pytest.raises(
            RepositoryIntegrityError
        ):
            getattr(repo, operation)(*args)

    assert calls == 2
    assert repo._quarantined is True
    assert repo._closed is True

    assert_access_blocked(repo)


# --------------------------------------------------
# Physical close failure during quarantine
# --------------------------------------------------


class CloseFailureProxy:

    def __init__(self, connection):
        self.connection = connection
        self.close_attempts = 0
        self.fail_close = True

    def __enter__(self):
        self.connection.__enter__()
        return self

    def __exit__(self, *args):
        return self.connection.__exit__(*args)

    def __getattr__(self, name):
        return getattr(self.connection, name)

    def close(self):
        self.close_attempts += 1

        if self.fail_close:
            raise sqlite3.OperationalError(
                SECRET
            )

        self.connection.close()


@pytest.mark.parametrize(
    "operation,args",
    OPERATIONS,
)
def test_quarantine_survives_physical_close_failure(
    repo, operation, args
):
    if operation != "create_pending":
        repo.create_pending(SID, OID)

    connection = repo._conn
    proxy = CloseFailureProxy(connection)

    repo._conn = proxy

    try:
        connection.set_authorizer(
            deny_transactions(
                "COMMIT",
                "ROLLBACK",
            )
        )

        with pytest.raises(
            RepositoryIntegrityError
        ) as captured:
            getattr(repo, operation)(*args)

        assert_safe_error(
            captured.value,
            "Repository write failed",
        )

        assert repo._quarantined is True
        assert repo._closed is False
        assert proxy.close_attempts == 1

        assert connection.in_transaction

        # Logical denial must not depend on
        # successful physical resource closure.
        assert_access_blocked(repo)

        with pytest.raises(
            RepositoryIntegrityError,
            match="^Repository closure failed$",
        ):
            repo.close()

        assert proxy.close_attempts == 2
        assert_access_blocked(repo)

    finally:
        connection.set_authorizer(None)
        proxy.fail_close = False
        repo.close()

    assert repo._closed is True
    assert repo._quarantined is True
    assert proxy.close_attempts == 3

    with pytest.raises(sqlite3.ProgrammingError):
        connection.execute("SELECT 1")

    repo.close()

    assert proxy.close_attempts == 3
    assert_access_blocked(repo)


# --------------------------------------------------
# Transaction-state inspection failure
# --------------------------------------------------


@pytest.mark.parametrize(
    "error_type",
    [
        sqlite3.OperationalError,
        sqlite3.ProgrammingError,
    ],
)
def test_transaction_inspection_failure_quarantines(
    repo, error_type
):
    connection = repo._conn

    class BrokenInspection:

        @property
        def in_transaction(self):
            raise error_type(SECRET)

        def close(self):
            connection.close()

    repo._conn = BrokenInspection()

    repo._recover_failed_transaction()

    assert repo._quarantined is True
    assert repo._closed is True

    assert_access_blocked(repo)

    with pytest.raises(sqlite3.ProgrammingError):
        connection.execute("SELECT 1")


# --------------------------------------------------
# Successful rollback must preserve usability
# --------------------------------------------------


@pytest.mark.parametrize(
    "operation,args",
    OPERATIONS,
)
def test_successful_rollback_does_not_quarantine(
    repo, operation, args
):
    if operation != "create_pending":
        repo.create_pending(SID, OID)

    before = repo.get(SID)

    repo._conn.set_authorizer(
        deny_transactions("COMMIT")
    )

    try:
        with pytest.raises(
            RepositoryIntegrityError,
            match="^Repository write failed$",
        ):
            getattr(repo, operation)(*args)

    finally:
        repo._conn.set_authorizer(None)

    assert repo._quarantined is False
    assert repo._closed is False
    assert not repo._conn.in_transaction

    assert repo.get(SID) == before

    result = getattr(repo, operation)(*args)

    assert repo.get(SID) == result


# --------------------------------------------------
# Repository isolation and no automatic reopening
# --------------------------------------------------


def test_quarantine_isolated_to_failed_instance(
    repo
):
    other = SubjectRepository()

    try:
        original = other.create_pending(
            SID, OID
        )

        repo._conn.set_authorizer(
            deny_transactions(
                "COMMIT",
                "ROLLBACK",
            )
        )

        with pytest.raises(
            RepositoryIntegrityError
        ):
            repo.create_pending(SID, OID)

        assert repo._quarantined is True
        assert_access_blocked(repo)

        assert other._quarantined is False
        assert other._closed is False

        assert other.get(SID) == original

        verified = other.mark_verified(SID)

        assert verified.verification_status is (
            VerificationStatus.VERIFIED
        )

    finally:
        other.close()


def test_quarantine_cannot_implicitly_reopen(
    repo, monkeypatch
):
    repo._conn.set_authorizer(
        deny_transactions(
            "COMMIT",
            "ROLLBACK",
        )
    )

    with pytest.raises(
        RepositoryIntegrityError
    ):
        repo.create_pending(SID, OID)

    def forbidden_connect(*args, **kwargs):
        pytest.fail(
            "Unexpected automatic reopening"
        )

    monkeypatch.setattr(
        sqlite3,
        "connect",
        forbidden_connect,
    )

    assert_access_blocked(repo)

    repo.close()

    assert_access_blocked(repo)


def test_quarantine_blocks_before_input_validation(
    repo
):
    repo._quarantine()

    operations = [
        ("get", (None,)),
        ("create_pending", (None, None)),
        ("mark_verified", (None,)),
        ("revoke", (None,)),
    ]

    for operation, args in operations:
        with pytest.raises(
            RepositoryClosedError,
            match="^Repository is closed$",
        ):
            getattr(repo, operation)(*args)
