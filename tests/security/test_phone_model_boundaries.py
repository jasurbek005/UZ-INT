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

from modules.phone.validation import (
    require_identifier,
    require_utc_datetime,
    require_enum,
)


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


class CustomString(str):
    pass


class CustomDatetime(datetime):
    pass


class CustomFrozenSet(frozenset):
    pass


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
        scopes=frozenset({ConsentScope.CONTACT_TAGS}),
        created_at=NOW,
        expires_at=NOW + timedelta(hours=1),
    )


# ==========================================
# IDENTIFIER BOUNDARIES
# ==========================================

@pytest.mark.parametrize("value", [
    "a",
    "A",
    "0",
    "a" * 127,
    "a" * 128,
    "subject_001",
    "owner-001",
    "analyst.001",
    "ABC_xyz-123.456",
])
def test_valid_identifier_boundaries(value):
    require_identifier(value, "identifier")


@pytest.mark.parametrize("value", [
    "a" * 129,
    "a" * 10000,
    "\u200b",
    "owner\u200b001",
    "owner\u200d001",
    "owner\u202e001",
    "owner\ufeff001",
    "owner\u00a0001",
    "owner\t001",
    "owner\r001",
    "owner\n001",
    "owner\x00",
    " owner",
    "owner ",
    "owner/001",
    "owner\\001",
    "owner:001",
    "owner@001",
    CustomString("owner-001"),
    b"owner-001",
])
def test_invalid_identifier_boundaries(value):
    with pytest.raises(ValueError):
        require_identifier(value, "identifier")


# ==========================================
# DATETIME BOUNDARIES
# ==========================================

@pytest.mark.parametrize("value", [
    datetime.min.replace(tzinfo=timezone.utc),
    datetime.max.replace(tzinfo=timezone.utc),
    NOW,
    NOW + timedelta(microseconds=1),
])
def test_valid_datetime_boundaries(value):
    require_utc_datetime(value, "timestamp")


@pytest.mark.parametrize("value", [
    datetime.min,
    datetime.max,
    CustomDatetime(2026, 1, 1, tzinfo=timezone.utc),
    NOW.replace(fold=1),
    NOW.astimezone(timezone(timedelta(hours=-5))),
    NOW.astimezone(timezone(timedelta(hours=5, minutes=30))),
    NOW.replace(tzinfo=timezone(timedelta(0), "Custom UTC")),
])
def test_invalid_datetime_boundaries(value):
    with pytest.raises(ValueError):
        require_utc_datetime(value, "timestamp")


def test_minimum_consent_duration(consent):
    result = replace(
        consent,
        expires_at=NOW + timedelta(microseconds=1),
    )

    assert result.expires_at - result.created_at == timedelta(
        microseconds=1
    )


def test_negative_microsecond_duration(consent):
    with pytest.raises(ValueError):
        replace(
            consent,
            expires_at=NOW - timedelta(microseconds=1),
        )


def test_maximum_datetime_range(consent):
    result = replace(
        consent,
        created_at=datetime.min.replace(tzinfo=timezone.utc),
        expires_at=datetime.max.replace(tzinfo=timezone.utc),
    )

    assert result.created_at < result.expires_at


def test_revocation_at_expiration(consent):
    result = replace(
        consent,
        revoked_at=consent.expires_at,
    )

    assert result.revoked_at == result.expires_at


# ==========================================
# STRICT TYPE BOUNDARIES
# ==========================================

def test_reject_frozenset_subclass(consent):
    with pytest.raises(ValueError):
        replace(
            consent,
            scopes=CustomFrozenSet({
                ConsentScope.CONTACT_TAGS,
            }),
        )


def test_reject_mixed_scope_types(consent):
    with pytest.raises(ValueError):
        replace(
            consent,
            scopes=frozenset({
                ConsentScope.CONTACT_TAGS,
                "unknown-scope",
            }),
        )


def test_reject_string_subclass_identifier(subject):
    with pytest.raises(ValueError):
        replace(
            subject,
            owner_id=CustomString("owner-001"),
        )


def test_reject_wrong_enum_type():
    with pytest.raises(ValueError):
        require_enum(
            VerificationStatus.VERIFIED,
            ConsentScope,
            "scope",
        )


# ==========================================
# IMMUTABILITY AND REPLACEMENT
# ==========================================

def test_subject_has_no_instance_dictionary(subject):
    assert not hasattr(subject, "__dict__")


def test_consent_has_no_instance_dictionary(consent):
    assert not hasattr(consent, "__dict__")


def test_decision_has_no_instance_dictionary():
    decision = ConsentDecision(
        True,
        ConsentDecisionReason.AUTHORIZED,
    )

    assert not hasattr(decision, "__dict__")


def test_cannot_add_subject_attribute(subject):
    with pytest.raises((
        FrozenInstanceError,
        AttributeError,
        TypeError,
    )):
        subject.extra = "synthetic"


def test_cannot_add_consent_attribute(consent):
    with pytest.raises((
        FrozenInstanceError,
        AttributeError,
        TypeError,
    )):
        consent.extra = "synthetic"


def test_replace_preserves_original_consent(consent):
    updated = replace(
        consent,
        revoked_at=NOW + timedelta(minutes=1),
    )

    assert consent.revoked_at is None
    assert updated.revoked_at is not None
    assert updated is not consent


def test_replace_revalidates_consent(consent):
    with pytest.raises(ValueError):
        replace(consent, granted_to="")


def test_replace_revalidates_subject(subject):
    with pytest.raises(ValueError):
        replace(subject, owner_id="")


# ==========================================
# ERROR MESSAGE PRIVACY
# ==========================================

def test_identifier_error_does_not_echo_input():
    marker = "synthetic/private/value"

    with pytest.raises(ValueError) as exc:
        require_identifier(marker, "identifier")

    assert marker not in str(exc.value)


def test_datetime_error_does_not_echo_input():
    marker = "synthetic-private-timestamp"

    with pytest.raises(ValueError) as exc:
        require_utc_datetime(marker, "timestamp")

    assert marker not in str(exc.value)


def test_enum_error_does_not_echo_input():
    marker = "synthetic-private-scope"

    with pytest.raises(ValueError) as exc:
        require_enum(marker, ConsentScope, "scope")

    assert marker not in str(exc.value)
