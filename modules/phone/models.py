from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from modules.phone.validation import (
    require_enum,
    require_identifier,
    require_utc_datetime,
)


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

    def __post_init__(self) -> None:
        require_identifier(
            self.subject_id,
            "subject_id",
        )
        require_identifier(
            self.owner_id,
            "owner_id",
        )
        require_enum(
            self.verification_status,
            VerificationStatus,
            "verification_status",
        )

        if self.verified_at is not None:
            require_utc_datetime(
                self.verified_at,
                "verified_at",
            )

        if self.verification_status is VerificationStatus.PENDING:
            if self.verified_at is not None:
                raise ValueError(
                    "Pending subject cannot have verification time"
                )

        if self.verification_status is VerificationStatus.VERIFIED:
            if self.verified_at is None:
                raise ValueError(
                    "Verified subject requires verification time"
                )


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

    def __post_init__(self) -> None:
        for field in (
            "consent_id",
            "subject_id",
            "granted_by",
            "granted_to",
        ):
            require_identifier(
                getattr(self, field),
                field,
            )

        if type(self.scopes) is not frozenset:
            raise ValueError(
                "Scopes must be a frozenset"
            )

        if not self.scopes:
            raise ValueError(
                "Consent scopes cannot be empty"
            )

        for scope in self.scopes:
            require_enum(
                scope,
                ConsentScope,
                "scope",
            )

        require_utc_datetime(
            self.created_at,
            "created_at",
        )

        require_utc_datetime(
            self.expires_at,
            "expires_at",
        )

        if self.expires_at <= self.created_at:
            raise ValueError(
                "Consent expiration must follow creation"
            )

        if self.revoked_at is not None:
            require_utc_datetime(
                self.revoked_at,
                "revoked_at",
            )

            if self.revoked_at < self.created_at:
                raise ValueError(
                    "Revocation cannot precede creation"
                )


@dataclass(frozen=True, slots=True)
class ConsentDecision:
    allowed: bool
    reason: ConsentDecisionReason

    def __post_init__(self) -> None:
        if type(self.allowed) is not bool:
            raise ValueError(
                "Allowed must be boolean"
            )

        require_enum(
            self.reason,
            ConsentDecisionReason,
            "reason",
        )

        authorized = (
            self.reason
            is ConsentDecisionReason.AUTHORIZED
        )

        if self.allowed != authorized:
            raise ValueError(
                "Inconsistent consent decision"
            )
