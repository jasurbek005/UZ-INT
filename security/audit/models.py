from dataclasses import dataclass
from enum import Enum


class AuditAction(str, Enum):
    AUTHORIZATION = "authorization"
    VIEW_ASSET = "view_asset"
    IMPORT_EVIDENCE = "import_evidence"
    ANALYZE_EVIDENCE = "analyze_evidence"
    ASSESS_RISK = "assess_risk"
    GENERATE_REPORT = "generate_report"


class AuditOutcome(str, Enum):
    SUCCESS = "success"
    DENIED = "denied"
    FAILURE = "failure"


@dataclass(frozen=True, slots=True)
class AuditRecord:
    sequence: int
    timestamp: str
    principal_id: str
    asset_id: str
    action: AuditAction
    outcome: AuditOutcome
    previous_hash: str
    record_hash: str
