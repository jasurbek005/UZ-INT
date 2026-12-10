from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class EvidenceType(str, Enum):
    SECURITY_REPORT = "security_report"
    CONFIGURATION = "configuration"
    SYSTEM_LOG = "system_log"
    ASSESSMENT_RESULT = "assessment_result"


@dataclass(frozen=True, slots=True)
class Evidence:
    evidence_id: str
    asset_id: str
    evidence_type: EvidenceType
    submitted_by: str
    created_at: datetime
    sha256: str
    size_bytes: int
    content: bytes
