from dataclasses import dataclass
from enum import Enum


class RiskLevel(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    rule_id: str
    asset_id: str
    evidence_id: str
    score: int
    level: RiskLevel
    recommendation: str
