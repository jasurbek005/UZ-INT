from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from modules.phone.authorization import (
    ConsentAuthorizationEngine,
)

from modules.phone.models import (
    ConsentDecisionReason as Reason,
    ConsentRecord,
    ConsentScope,
    PhoneSubject,
    VerificationStatus,
)


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
SECOND = timedelta(seconds=1)
MICROSECOND = timedelta(microseconds=1)
DAY = timedelta(days=1)


@pytest.fixture
def engine(monkeypatch):
    monkeypatch.setattr(
        ConsentAuthorizationEngine,
        "_now",
        staticmethod(lambda: NOW),
    )
    return ConsentAuthorizationEngine()


@pytest.fixture
def subject():
    return PhoneSubject(
        subject_id="subject-001",
        owner_id="owner-001",
        verification_status=VerificationStatus.VERIFIED,
        verified_at=NOW - DAY,
    )


@pytest.fixture
def consent():
    return ConsentRecord(
        consent_id="consent-001",
        subject_id="subject-001",
        granted_by="owner-001",
        granted_to="analyst-001",
        scopes=frozenset({ConsentScope.CONTACT_TAGS}),
        created_at=NOW - SECOND,
        expires_at=NOW + DAY,
    )


def evaluate(engine, subject, consent, **changes):
    request = {
        "requester_id": "analyst-001",
        "subject_id": "subject-001",
        "scope": ConsentScope.CONTACT_TAGS,
        "subject": subject,
        "consent": consent,
    }

    request.update(changes)
    return engine.authorize(**request)


def assert_denied(decision, reason):
    assert decision.allowed is False
    assert decision.reason is reason


def test_valid_authorization(engine, subject, consent):
    result = evaluate(engine, subject, consent)

    assert result.allowed is True
    assert result.reason is Reason.AUTHORIZED


def test_missing_consent(engine, subject):
    assert_denied(
        evaluate(engine, subject, None),
        Reason.NO_CONSENT,
    )


@pytest.mark.parametrize("field", [
    "requester_id",
    "subject_id",
])
@pytest.mark.parametrize("value", [
    None, True, False, 123, "", " ",
    "invalid/id", "invalid id", "a" * 129,
    [], {}, b"analyst-001",
])
def test_invalid_identifiers(
    engine, subject, consent, field, value,
):
    assert_denied(
        evaluate(engine, subject, consent, **{field: value}),
        Reason.INVALID_REQUEST,
    )


@pytest.mark.parametrize("value", [
    None, True, 1, "", "contact_tags", [], {},
])
def test_invalid_scope(engine, subject, consent, value):
    assert_denied(
        evaluate(engine, subject, consent, scope=value),
        Reason.INVALID_REQUEST,
    )


@pytest.mark.parametrize("value", [
    None, True, 1, "", [], {},
])
def test_invalid_subject(engine, consent, value):
    assert_denied(
        evaluate(engine, value, consent),
        Reason.INVALID_REQUEST,
    )


@pytest.mark.parametrize("value", [
    True, False, 1, "", [], {},
])
def test_invalid_consent(engine, subject, value):
    assert_denied(
        evaluate(engine, subject, value),
        Reason.INVALID_REQUEST,
    )


def test_pending_subject(engine, subject, consent):
    subject = replace(
        subject,
        verification_status=VerificationStatus.PENDING,
        verified_at=None,
    )

    assert_denied(
        evaluate(engine, subject, consent),
        Reason.SUBJECT_UNVERIFIED,
    )


def test_revoked_subject(engine, subject, consent):
    subject = replace(
        subject,
        verification_status=VerificationStatus.REVOKED,
    )

    assert_denied(
        evaluate(engine, subject, consent),
        Reason.SUBJECT_UNVERIFIED,
    )


def test_future_verification(engine, subject, consent):
    subject = replace(subject, verified_at=NOW + SECOND)

    assert_denied(
        evaluate(engine, subject, consent),
        Reason.SUBJECT_UNVERIFIED,
    )


def test_request_subject_mismatch(engine, subject, consent):
    assert_denied(
        evaluate(
            engine, subject, consent,
            subject_id="subject-002",
        ),
        Reason.SUBJECT_MISMATCH,
    )


def test_consent_subject_mismatch(engine, subject, consent):
    consent = replace(consent, subject_id="subject-002")

    assert_denied(
        evaluate(engine, subject, consent),
        Reason.SUBJECT_MISMATCH,
    )


def test_invalid_grantor(engine, subject, consent):
    consent = replace(consent, granted_by="other-owner")

    assert_denied(
        evaluate(engine, subject, consent),
        Reason.INVALID_REQUEST,
    )


def test_cross_user_request(engine, subject, consent):
    assert_denied(
        evaluate(
            engine, subject, consent,
            requester_id="analyst-002",
        ),
        Reason.GRANTEE_MISMATCH,
    )


def test_scope_mismatch(engine, subject, consent):
    assert_denied(
        evaluate(
            engine, subject, consent,
            scope=ConsentScope.REPUTATION,
        ),
        Reason.SCOPE_MISMATCH,
    )


def test_multiple_scopes(engine, subject, consent):
    consent = replace(
        consent,
        scopes=frozenset({
            ConsentScope.CONTACT_TAGS,
            ConsentScope.REPUTATION,
        }),
    )

    assert evaluate(
        engine, subject, consent,
        scope=ConsentScope.REPUTATION,
    ).allowed is True


@pytest.mark.parametrize("offset,allowed", [
    (-MICROSECOND, False),
    (timedelta(0), False),
    (MICROSECOND, True),
])
def test_expiration_boundary(
    engine, subject, consent, offset, allowed,
):
    consent = replace(consent, expires_at=NOW + offset)

    decision = evaluate(engine, subject, consent)
    assert decision.allowed is allowed

    if not allowed:
        assert decision.reason is Reason.CONSENT_EXPIRED


@pytest.mark.parametrize("offset,allowed", [
    (-MICROSECOND, True),
    (timedelta(0), True),
    (MICROSECOND, False),
])
def test_creation_boundary(
    engine, subject, consent, offset, allowed,
):
    consent = replace(consent, created_at=NOW + offset)

    assert evaluate(
        engine, subject, consent,
    ).allowed is allowed


@pytest.mark.parametrize("offset", [
    -SECOND,
    timedelta(0),
    SECOND,
    DAY * 2,
])
def test_any_revocation_denied(
    engine, subject, consent, offset,
):
    consent = replace(consent, revoked_at=NOW + offset)

    assert_denied(
        evaluate(engine, subject, consent),
        Reason.CONSENT_REVOKED,
    )


@pytest.mark.parametrize("offset,allowed", [
    (-MICROSECOND, True),
    (timedelta(0), True),
    (MICROSECOND, False),
])
def test_maximum_lifetime(
    engine, subject, consent, offset, allowed,
):
    consent = replace(
        consent,
        expires_at=consent.created_at + DAY * 30 + offset,
    )

    assert evaluate(
        engine, subject, consent,
    ).allowed is allowed


def test_consent_before_verification(
    engine, subject, consent,
):
    subject = replace(subject, verified_at=NOW)

    assert_denied(
        evaluate(engine, subject, consent),
        Reason.INVALID_REQUEST,
    )


def test_consent_at_verification(engine, subject, consent):
    subject = replace(
        subject,
        verified_at=consent.created_at,
    )

    assert evaluate(engine, subject, consent).allowed is True


@pytest.mark.parametrize("value", [
    None,
    "2026-01-01",
    datetime(2026, 1, 1),
    NOW.replace(fold=1),
    NOW.astimezone(timezone(timedelta(hours=5))),
])
def test_invalid_clock(
    monkeypatch, engine, subject, consent, value,
):
    monkeypatch.setattr(
        ConsentAuthorizationEngine,
        "_now",
        staticmethod(lambda: value),
    )

    assert_denied(
        evaluate(engine, subject, consent),
        Reason.INVALID_REQUEST,
    )


def test_clock_called_once(
    monkeypatch, engine, subject, consent,
):
    calls = []

    def clock():
        calls.append(1)
        return NOW

    monkeypatch.setattr(
        ConsentAuthorizationEngine,
        "_now",
        staticmethod(clock),
    )

    assert evaluate(engine, subject, consent).allowed is True
    assert len(calls) == 1


@pytest.mark.parametrize("field,value", [
    ("owner_id", None),
    ("subject_id", []),
    ("verification_status", "verified"),
    ("verified_at", None),
    ("verified_at", "invalid"),
])
def test_malformed_subject(
    engine, subject, consent, field, value,
):
    object.__setattr__(subject, field, value)

    assert_denied(
        evaluate(engine, subject, consent),
        Reason.INVALID_REQUEST,
    )


@pytest.mark.parametrize("field,value", [
    ("consent_id", None),
    ("subject_id", []),
    ("granted_by", True),
    ("granted_to", {}),
    ("scopes", frozenset()),
    ("scopes", frozenset({"contact_tags"})),
    ("created_at", None),
    ("expires_at", "invalid"),
    ("revoked_at", "invalid"),
])
def test_malformed_consent(
    engine, subject, consent, field, value,
):
    object.__setattr__(consent, field, value)

    assert_denied(
        evaluate(engine, subject, consent),
        Reason.INVALID_REQUEST,
    )


def test_incomplete_subject(engine, consent):
    subject = object.__new__(PhoneSubject)

    assert_denied(
        evaluate(engine, subject, consent),
        Reason.INVALID_REQUEST,
    )


def test_incomplete_consent(engine, subject):
    consent = object.__new__(ConsentRecord)

    assert_denied(
        evaluate(engine, subject, consent),
        Reason.INVALID_REQUEST,
    )


def test_decision_does_not_expose_identifiers(
    engine, subject, consent,
):
    decision = evaluate(engine, subject, consent)
    output = repr(decision)

    for identifier in (
        subject.subject_id,
        subject.owner_id,
        consent.consent_id,
        consent.granted_to,
    ):
        assert identifier not in output


def test_real_system_clock_utc():
    engine = ConsentAuthorizationEngine()

    before = datetime.now(timezone.utc)
    actual = engine._now()
    after = datetime.now(timezone.utc)

    assert type(actual) is datetime
    assert actual.tzinfo is timezone.utc
    assert actual.fold == 0
    assert before <= actual <= after


def test_authorization_with_real_system_clock():
    engine = ConsentAuthorizationEngine()
    now = datetime.now(timezone.utc)

    subject = PhoneSubject(
        subject_id="subject-clock-001",
        owner_id="owner-clock-001",
        verification_status=VerificationStatus.VERIFIED,
        verified_at=now - DAY,
    )

    consent = ConsentRecord(
        consent_id="consent-clock-001",
        subject_id=subject.subject_id,
        granted_by=subject.owner_id,
        granted_to="analyst-clock-001",
        scopes=frozenset({ConsentScope.CONTACT_TAGS}),
        created_at=now - SECOND,
        expires_at=now + DAY,
    )

    decision = engine.authorize(
        requester_id="analyst-clock-001",
        subject_id=subject.subject_id,
        scope=ConsentScope.CONTACT_TAGS,
        subject=subject,
        consent=consent,
    )

    assert decision.allowed is True
    assert decision.reason is Reason.AUTHORIZED
