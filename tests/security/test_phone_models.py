from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from modules.phone.models import (
    ConsentDecision,
    ConsentDecisionReason,
    ConsentRecord,
    ConsentScope,
    PhoneSubject,
    VerificationStatus,
)


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture
def subject():
    return PhoneSubject(
        subject_id="subject-001",
        owner_id="owner-001",
        verification_status=VerificationStatus.VERIFIED,
        verified_at=NOW,
    )


@pytest.fixture
def consent():
    return ConsentRecord(
        consent_id="consent-001",
        subject_id="subject-001",
        granted_by="owner-001",
        granted_to="analyst-001",
        scopes=frozenset({
            ConsentScope.CONTACT_TAGS,
        }),
        created_at=NOW,
        expires_at=NOW + timedelta(hours=1),
    )


# ==========================================
# SUBJECT VALIDATION
# ==========================================

def test_valid_verified_subject(subject):
    assert subject.verification_status is VerificationStatus.VERIFIED
    assert subject.verified_at == NOW


def test_valid_pending_subject():
    subject = PhoneSubject(
        subject_id="subject-001",
        owner_id="owner-001",
        verification_status=VerificationStatus.PENDING,
    )

    assert subject.verified_at is None


@pytest.mark.parametrize("field", [
    "subject_id",
    "owner_id",
])
@pytest.mark.parametrize("value", [
    "",
    " ",
    None,
    123,
    True,
    "a" * 129,
    "invalid/id",
    "invalid id",
    "invalid\nid",
    "invalid\x00id",
    "foydalanuvchi-ў",
])
def test_invalid_subject_identifiers(subject, field, value):
    with pytest.raises(ValueError):
        replace(subject, **{field: value})


@pytest.mark.parametrize("status", [
    "verified",
    "pending",
    "",
    None,
    1,
    True,
])
def test_invalid_verification_status(subject, status):
    with pytest.raises(ValueError):
        replace(subject, verification_status=status)


def test_verified_requires_timestamp(subject):
    with pytest.raises(ValueError):
        replace(subject, verified_at=None)


def test_pending_rejects_timestamp(subject):
    with pytest.raises(ValueError):
        replace(
            subject,
            verification_status=VerificationStatus.PENDING,
        )


def test_revoked_subject_preserves_timestamp(subject):
    revoked = replace(
        subject,
        verification_status=VerificationStatus.REVOKED,
    )

    assert revoked.verified_at == NOW


def test_revoked_subject_without_timestamp(subject):
    revoked = replace(
        subject,
        verification_status=VerificationStatus.REVOKED,
        verified_at=None,
    )

    assert revoked.verified_at is None


# ==========================================
# CONSENT IDENTIFIERS
# ==========================================

@pytest.mark.parametrize("field", [
    "consent_id",
    "subject_id",
    "granted_by",
    "granted_to",
])
@pytest.mark.parametrize("value", [
    "",
    None,
    123,
    True,
    "a" * 129,
    "invalid/id",
    "invalid\nid",
    "invalid\x00id",
])
def test_invalid_consent_identifiers(consent, field, value):
    with pytest.raises(ValueError):
        replace(consent, **{field: value})


# ==========================================
# TIMESTAMP VALIDATION
# ==========================================

@pytest.mark.parametrize("value", [
    NOW.replace(tzinfo=None),
    NOW.astimezone(timezone(timedelta(hours=5))),
    NOW.replace(fold=1),
    "2026-01-01",
    123456,
    True,
])
def test_invalid_verification_timestamp(subject, value):
    with pytest.raises(ValueError):
        replace(subject, verified_at=value)


@pytest.mark.parametrize("field", [
    "created_at",
    "expires_at",
    "revoked_at",
])
@pytest.mark.parametrize("value", [
    NOW.replace(tzinfo=None),
    NOW.astimezone(timezone(timedelta(hours=5))),
    NOW.replace(fold=1),
    "2026-01-01",
    123456,
    True,
])
def test_invalid_consent_timestamp(consent, field, value):
    with pytest.raises(ValueError):
        replace(consent, **{field: value})


# ==========================================
# CONSENT SCOPES
# ==========================================

@pytest.mark.parametrize("scopes", [
    frozenset(),
    set(),
    {ConsentScope.CONTACT_TAGS},
    [ConsentScope.CONTACT_TAGS],
    (ConsentScope.CONTACT_TAGS,),
    frozenset({"contact_tags"}),
    frozenset({"unknown"}),
    frozenset({123}),
    frozenset({True}),
    frozenset({None}),
    None,
])
def test_invalid_consent_scopes(consent, scopes):
    with pytest.raises(ValueError):
        replace(consent, scopes=scopes)


def test_multiple_valid_scopes(consent):
    updated = replace(
        consent,
        scopes=frozenset({
            ConsentScope.CONTACT_TAGS,
            ConsentScope.REPUTATION,
        }),
    )

    assert len(updated.scopes) == 2


# ==========================================
# CONSENT LIFECYCLE
# ==========================================

def test_valid_consent(consent):
    assert consent.expires_at > consent.created_at
    assert consent.revoked_at is None


def test_equal_creation_and_expiration(consent):
    with pytest.raises(ValueError):
        replace(consent, expires_at=NOW)


def test_expiration_before_creation(consent):
    with pytest.raises(ValueError):
        replace(
            consent,
            expires_at=NOW - timedelta(seconds=1),
        )


def test_revocation_before_creation(consent):
    with pytest.raises(ValueError):
        replace(
            consent,
            revoked_at=NOW - timedelta(seconds=1),
        )


def test_valid_revocation(consent):
    revoked = replace(
        consent,
        revoked_at=NOW + timedelta(minutes=5),
    )

    assert revoked.revoked_at is not None


def test_revocation_at_creation(consent):
    revoked = replace(consent, revoked_at=NOW)

    assert revoked.revoked_at == NOW


def test_revocation_after_expiration(consent):
    revoked = replace(
        consent,
        revoked_at=consent.expires_at + timedelta(hours=1),
    )

    assert revoked.revoked_at > revoked.expires_at


# ==========================================
# DECISION CONSISTENCY
# ==========================================

def test_authorized_decision():
    decision = ConsentDecision(
        allowed=True,
        reason=ConsentDecisionReason.AUTHORIZED,
    )

    assert decision.allowed is True


@pytest.mark.parametrize("reason", [
    reason
    for reason in ConsentDecisionReason
    if reason is not ConsentDecisionReason.AUTHORIZED
])
def test_valid_denied_decisions(reason):
    decision = ConsentDecision(False, reason)

    assert decision.allowed is False


@pytest.mark.parametrize("reason", [
    reason
    for reason in ConsentDecisionReason
    if reason is not ConsentDecisionReason.AUTHORIZED
])
def test_inconsistent_allowed_decisions(reason):
    with pytest.raises(ValueError):
        ConsentDecision(True, reason)


def test_inconsistent_denied_decision():
    with pytest.raises(ValueError):
        ConsentDecision(
            False,
            ConsentDecisionReason.AUTHORIZED,
        )


@pytest.mark.parametrize("allowed", [
    0,
    1,
    None,
    "true",
    "false",
    [],
])
def test_invalid_decision_boolean(allowed):
    with pytest.raises(ValueError):
        ConsentDecision(
            allowed,
            ConsentDecisionReason.AUTHORIZED,
        )


@pytest.mark.parametrize("reason", [
    "authorized",
    "no_consent",
    None,
    123,
    True,
])
def test_invalid_decision_reason(reason):
    with pytest.raises(ValueError):
        ConsentDecision(False, reason)


# ==========================================
# IMMUTABILITY
# ==========================================

def test_subject_immutable(subject):
    with pytest.raises(FrozenInstanceError):
        subject.owner_id = "another-owner"


def test_consent_immutable(consent):
    with pytest.raises(FrozenInstanceError):
        consent.granted_to = "another-analyst"


def test_decision_immutable():
    decision = ConsentDecision(
        True,
        ConsentDecisionReason.AUTHORIZED,
    )

    with pytest.raises(FrozenInstanceError):
        decision.allowed = False


def test_scopes_immutable(consent):
    with pytest.raises(AttributeError):
        consent.scopes.add(ConsentScope.REPUTATION)
