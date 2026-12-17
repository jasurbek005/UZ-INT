from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class Permission(str, Enum):
    VIEW_ASSET = "view_asset"
    IMPORT_EVIDENCE = "import_evidence"
    ANALYZE_EVIDENCE = "analyze_evidence"
    GENERATE_REPORT = "generate_report"
    QUERY_BREACH = "query_breach"


@dataclass(frozen=True, slots=True)
class AuthorizationGrant:
    principal_id: str
    asset_id: str
    permissions: frozenset[Permission]
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    allowed: bool
    reason: str
