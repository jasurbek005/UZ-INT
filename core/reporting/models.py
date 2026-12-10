from dataclasses import dataclass
from datetime import datetime

from core.risk.models import RiskAssessment, RiskLevel


@dataclass(frozen=True, slots=True)
class SecurityReport:
    report_id: str
    asset_id: str
    asset_name: str
    evidence_id: str
    generated_by: str
    generated_at: datetime
    total_findings: int
    overall_risk: RiskLevel
    assessments: tuple[RiskAssessment, ...]
