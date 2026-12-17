"""Validated intelligence source metadata."""

from dataclasses import dataclass
from enum import Enum

from security.policies.identifiers import valid_identifier


class SourceCategory(str, Enum):
    BREACH_METADATA = "breach_metadata"
    THREAT_INTELLIGENCE = "threat_intelligence"
    IOC_REPUTATION = "ioc_reputation"
    VULNERABILITY = "vulnerability"
    TRANSPORT_DIAGNOSTIC = "transport_diagnostic"
    LABORATORY = "laboratory"


class SourceStatus(str, Enum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    SUSPENDED = "suspended"
    REVOKED = "revoked"


class TransportType(str, Enum):
    OFFLINE = "offline"
    HTTPS = "https"
    TOR = "tor"


@dataclass(frozen=True, slots=True)
class IntelligenceSource:
    source_id: str
    display_name: str
    category: SourceCategory
    transport: TransportType
    status: SourceStatus = SourceStatus.PROPOSED

    def __post_init__(self):
        if not valid_identifier(self.source_id):
            raise ValueError("Invalid source identifier")

        if type(self.display_name) is not str:
            raise ValueError("Invalid source name")

        if not 1 <= len(self.display_name) <= 128:
            raise ValueError("Invalid source name length")

        if self.display_name != self.display_name.strip():
            raise ValueError("Invalid source name spacing")

        if not self.display_name.isprintable():
            raise ValueError("Invalid source name characters")

        if type(self.category) is not SourceCategory:
            raise ValueError("Invalid source category")

        if type(self.transport) is not TransportType:
            raise ValueError("Invalid transport type")

        if type(self.status) is not SourceStatus:
            raise ValueError("Invalid source status")

        if (
            self.category is SourceCategory.LABORATORY
            and self.transport is not TransportType.OFFLINE
        ):
            raise ValueError("Laboratory source must be offline")

        if (
            self.transport is TransportType.OFFLINE
            and self.category is not SourceCategory.LABORATORY
        ):
            raise ValueError("Invalid offline source category")
