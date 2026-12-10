from dataclasses import dataclass
from enum import Enum


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    asset_id: str
    evidence_id: str
    title: str
    severity: Severity
    description: str
    recommendation: str
