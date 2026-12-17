from dataclasses import dataclass
from enum import Enum


class AuditAction(str, Enum):
    AUTHORIZATION = "authorization"
    VIEW_ASSET = "view_asset"
    IMPORT_EVIDENCE = "import_evidence"
    ANALYZE_EVIDENCE = "analyze_evidence"
    ASSESS_RISK = "assess_risk"
    GENERATE_REPORT = "generate_report"

    SOURCE_VIEW = "source_view"
    SOURCE_APPROVAL = "source_approval"
    SOURCE_SUSPENSION = "source_suspension"
    SOURCE_REVOCATION = "source_revocation"
    SOURCE_OFFLINE_USE = "source_offline_use"
    SOURCE_AUTHORIZATION = "source_authorization"
    BREACH_QUERY = "breach_query"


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
