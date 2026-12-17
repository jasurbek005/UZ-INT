"""Security regression tests for the offline subject repository."""

from datetime import datetime, timezone

import pytest

from modules.phone.models import (
    PhoneSubject,
    VerificationStatus,
)

from modules.phone.subject_repository import (
    SubjectRepository,
    DuplicateSubjectError,
    InvalidSubjectError,
    SubjectNotFoundError,
    InvalidTransitionError,
    RepositoryIntegrityError,
    RepositoryClosedError,
)


NOW = datetime(
    2026, 1, 1, 12, 0, 0, 123456,
    tzinfo=timezone.utc,
)

SUBJECT_ID = "subject-001"
OWNER_ID = "owner-001"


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


def test_missing_subject_returns_none(repo):
    assert repo.get(SUBJECT_ID) is None


def test_create_pending(repo):
    result = repo.create_pending(
        SUBJECT_ID, OWNER_ID
    )

    assert type(result) is PhoneSubject
    assert result.subject_id == SUBJECT_ID
    assert result.owner_id == OWNER_ID
    assert result.verification_status is (
        VerificationStatus.PENDING
    )
    assert result.verified_at is None
    assert repo.get(SUBJECT_ID) == result


@pytest.mark.parametrize(
    "owner_id",
    [OWNER_ID, "different-owner"],
)
def test_duplicate_preserves_record(repo, owner_id):
    original = repo.create_pending(
        SUBJECT_ID, OWNER_ID
    )

    with pytest.raises(DuplicateSubjectError):
        repo.create_pending(
            SUBJECT_ID, owner_id
        )

    assert repo.get(SUBJECT_ID) == original


INVALID_IDENTIFIERS = [
    None,
    True,
    False,
    123,
    1.5,
    b"subject",
    [],
    {},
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
]


@pytest.mark.parametrize(
    "invalid", INVALID_IDENTIFIERS
)
def test_invalid_subject_creation(repo, invalid):
    with pytest.raises(InvalidSubjectError):
        repo.create_pending(
            invalid, OWNER_ID
        )

    assert repo.get(SUBJECT_ID) is None


@pytest.mark.parametrize(
    "invalid", INVALID_IDENTIFIERS
)
def test_invalid_owner_creation(repo, invalid):
    with pytest.raises(InvalidSubjectError):
        repo.create_pending(
            SUBJECT_ID, invalid
        )

    assert repo.get(SUBJECT_ID) is None


@pytest.mark.parametrize(
    "operation",
    ["get", "mark_verified", "revoke"],
)
@pytest.mark.parametrize(
    "invalid", INVALID_IDENTIFIERS
)
def test_invalid_operation_identifier(
    repo, operation, invalid
):
    original = repo.create_pending(
        SUBJECT_ID, OWNER_ID
    )

    with pytest.raises(InvalidSubjectError):
        getattr(repo, operation)(invalid)

    assert repo.get(SUBJECT_ID) == original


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
    repo, identifier
):
    subject = repo.create_pending(
        identifier, identifier
    )

    assert subject.subject_id == identifier
    assert subject.owner_id == identifier
    assert repo.get(identifier) == subject


@pytest.mark.parametrize(
    "operation",
    ["mark_verified", "revoke"],
)
def test_missing_transition_no_creation(
    repo, operation
):
    with pytest.raises(SubjectNotFoundError):
        getattr(repo, operation)(SUBJECT_ID)

    assert repo.get(SUBJECT_ID) is None


def test_pending_to_verified(repo):
    repo.create_pending(
        SUBJECT_ID, OWNER_ID
    )

    verified = repo.mark_verified(SUBJECT_ID)

    assert verified.verification_status is (
        VerificationStatus.VERIFIED
    )
    assert verified.verified_at == NOW
    assert verified.verified_at.tzinfo is timezone.utc
    assert verified.verified_at.fold == 0
    assert verified.subject_id == SUBJECT_ID
    assert verified.owner_id == OWNER_ID
    assert repo.get(SUBJECT_ID) == verified


def test_verified_to_revoked(repo):
    repo.create_pending(
        SUBJECT_ID, OWNER_ID
    )

    verified = repo.mark_verified(SUBJECT_ID)
    revoked = repo.revoke(SUBJECT_ID)

    assert revoked.verification_status is (
        VerificationStatus.REVOKED
    )
    assert revoked.verified_at == verified.verified_at
    assert revoked.owner_id == verified.owner_id
    assert repo.get(SUBJECT_ID) == revoked


def test_pending_to_revoked(repo):
    repo.create_pending(
        SUBJECT_ID, OWNER_ID
    )

    revoked = repo.revoke(SUBJECT_ID)

    assert revoked.verification_status is (
        VerificationStatus.REVOKED
    )
    assert revoked.verified_at is None
    assert repo.get(SUBJECT_ID) == revoked


@pytest.mark.parametrize(
    "initial_state,operation",
    [
        ("verified", "mark_verified"),
        ("revoked_pending", "mark_verified"),
        ("revoked_pending", "revoke"),
        ("revoked_verified", "mark_verified"),
        ("revoked_verified", "revoke"),
    ],
)
def test_invalid_transition_preserves_state(
    repo, initial_state, operation
):
    repo.create_pending(
        SUBJECT_ID, OWNER_ID
    )

    if initial_state in (
        "verified", "revoked_verified"
    ):
        repo.mark_verified(SUBJECT_ID)

    if initial_state.startswith("revoked"):
        repo.revoke(SUBJECT_ID)

    before = repo.get(SUBJECT_ID)

    with pytest.raises(InvalidTransitionError):
        getattr(repo, operation)(SUBJECT_ID)

    assert repo.get(SUBJECT_ID) == before


@pytest.mark.parametrize(
    "state",
    ["pending", "verified", "revoked"],
)
def test_duplicate_cannot_reset_lifecycle(
    repo, state
):
    repo.create_pending(
        SUBJECT_ID, OWNER_ID
    )

    if state == "verified":
        repo.mark_verified(SUBJECT_ID)
    elif state == "revoked":
        repo.revoke(SUBJECT_ID)

    before = repo.get(SUBJECT_ID)

    with pytest.raises(DuplicateSubjectError):
        repo.create_pending(
            SUBJECT_ID, "replacement-owner"
        )

    assert repo.get(SUBJECT_ID) == before


def test_repository_instance_isolation(repo):
    original = repo.create_pending(
        SUBJECT_ID, OWNER_ID
    )

    second = SubjectRepository()

    try:
        assert second.get(SUBJECT_ID) is None

        isolated = second.create_pending(
            SUBJECT_ID, "isolated-owner"
        )

        assert isolated.owner_id != original.owner_id
        assert repo.get(SUBJECT_ID) == original

        second.revoke(SUBJECT_ID)

        assert repo.get(SUBJECT_ID) == original

    finally:
        second.close()


@pytest.mark.parametrize(
    "operation,args",
    [
        ("get", (SUBJECT_ID,)),
        ("create_pending", (SUBJECT_ID, OWNER_ID)),
        ("mark_verified", (SUBJECT_ID,)),
        ("revoke", (SUBJECT_ID,)),
    ],
)
def test_operations_after_close(
    repo, operation, args
):
    repo.close()

    with pytest.raises(RepositoryClosedError):
        getattr(repo, operation)(*args)


def test_repeated_close(repo):
    repo.close()
    repo.close()

    with pytest.raises(RepositoryClosedError):
        repo.get(SUBJECT_ID)
