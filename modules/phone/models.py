from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class ConsentScope(str, Enum):
    CONTACT_TAGS = "contact_tags"
    REPUTATION = "reputation"


class VerificationStatus(str, Enum):
    PENDING = "pending"
    VERIFIED = "verified"
    REVOKED = "revoked"


class ConsentDecisionReason(str, Enum):
    AUTHORIZED = "authorized"
    INVALID_REQUEST = "invalid_request"
    SUBJECT_UNVERIFIED = "subject_unverified"
    SUBJECT_MISMATCH = "subject_mismatch"
    GRANTEE_MISMATCH = "grantee_mismatch"
    SCOPE_MISMATCH = "scope_mismatch"
    CONSENT_EXPIRED = "consent_expired"
    CONSENT_REVOKED = "consent_revoked"
    NO_CONSENT = "no_consent"


@dataclass(frozen=True, slots=True)
class PhoneSubject:
    subject_id: str
    owner_id: str
    verification_status: VerificationStatus
    verified_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class ConsentRecord:
    consent_id: str
    subject_id: str
    granted_by: str
    granted_to: str
    scopes: frozenset[ConsentScope]
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class ConsentDecision:
    allowed: bool
    reason: ConsentDecisionReason
