"""Validated metadata models for offline breach intelligence."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum

from security.policies.identifiers import valid_identifier


class ExposureCategory(str, Enum):
    EMAIL = "email"
    PHONE = "phone"
    CREDENTIAL = "credential"
    PASSWORD_HASH = "password_hash"
    API_CREDENTIAL = "api_credential"
    IDENTITY_DOCUMENT = "identity_document"
    FINANCIAL = "financial"
    CORPORATE_DOCUMENT = "corporate_document"
    DATABASE = "database"
    RANSOMWARE_CLAIM = "ransomware_claim"


class EvidenceStatus(str, Enum):
    UNVERIFIED = "unverified"
    CORROBORATED = "corroborated"
    CONFIRMED = "confirmed"
    DISPUTED = "disputed"
    STALE = "stale"


class ProviderStatus(str, Enum):
    MATCH_FOUND = "match_found"
    NO_MATCH = "no_match"
    SOURCE_UNAVAILABLE = "source_unavailable"
    ACCESS_DENIED = "access_denied"
    INVALID_RESPONSE = "invalid_response"


MAX_REPORTED_COUNT = 1_000_000_000


def require_identifier(value: str) -> None:
    if not valid_identifier(value):
        raise ValueError("Invalid internal identifier")


def require_utc(value: datetime) -> None:
    if type(value) is not datetime:
        raise ValueError("Invalid timestamp")

    if value.tzinfo is not timezone.utc:
        raise ValueError("UTC timestamp required")

    if value.fold != 0:
        raise ValueError("Invalid timestamp fold")


@dataclass(frozen=True, slots=True)
class ExposureSummary:
    category: ExposureCategory
    reported_count: int | None = None

    def __post_init__(self):
        if type(self.category) is not ExposureCategory:
            raise ValueError("Invalid exposure category")

        if self.reported_count is not None:
            if type(self.reported_count) is not int:
                raise ValueError("Invalid reported count")

            if not 1 <= self.reported_count <= MAX_REPORTED_COUNT:
                raise ValueError("Reported count out of range")


@dataclass(frozen=True, slots=True)
class BreachEvent:
    event_id: str
    source_id: str
    asset_id: str
    observed_at: datetime
    collected_at: datetime
    exposures: tuple[ExposureSummary, ...]

    evidence_status: EvidenceStatus = EvidenceStatus.UNVERIFIED

    def __post_init__(self):
        require_identifier(self.event_id)
        require_identifier(self.source_id)
        require_identifier(self.asset_id)

        require_utc(self.observed_at)
        require_utc(self.collected_at)

        if self.observed_at > self.collected_at:
            raise ValueError("Invalid event chronology")

        if type(self.evidence_status) is not EvidenceStatus:
            raise ValueError("Invalid evidence status")

        if type(self.exposures) is not tuple:
            raise ValueError("Invalid exposure collection")

        if not 1 <= len(self.exposures) <= len(ExposureCategory):
            raise ValueError("Invalid exposure collection size")

        seen = set()

        for exposure in self.exposures:
            if type(exposure) is not ExposureSummary:
                raise ValueError("Invalid exposure summary")

            if exposure.category in seen:
                raise ValueError("Duplicate exposure category")

            seen.add(exposure.category)


@dataclass(frozen=True, slots=True)
class BreachQueryResult:
    source_id: str
    asset_id: str
    checked_at: datetime
    status: ProviderStatus
    events: tuple[BreachEvent, ...] = ()

    MAX_EVENTS = 100

    def __post_init__(self):
        require_identifier(self.source_id)
        require_identifier(self.asset_id)
        require_utc(self.checked_at)

        if type(self.status) is not ProviderStatus:
            raise ValueError("Invalid provider status")

        if type(self.events) is not tuple:
            raise ValueError("Invalid event collection")

        if len(self.events) > self.MAX_EVENTS:
            raise ValueError("Event capacity exceeded")

        if self.status is ProviderStatus.MATCH_FOUND:
            if not self.events:
                raise ValueError("Missing exposure events")

        elif self.events:
            raise ValueError("Unexpected exposure events")

        seen = set()

        for event in self.events:
            if type(event) is not BreachEvent:
                raise ValueError("Invalid breach event")

            if event.source_id != self.source_id:
                raise ValueError("Source mismatch")

            if event.asset_id != self.asset_id:
                raise ValueError("Asset mismatch")

            if event.collected_at > self.checked_at:
                raise ValueError("Invalid collection chronology")

            if event.event_id in seen:
                raise ValueError("Duplicate event identifier")

            seen.add(event.event_id)
