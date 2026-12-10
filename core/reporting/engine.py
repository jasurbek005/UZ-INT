import json

from dataclasses import asdict
from datetime import datetime, timezone
from uuid import uuid4

from core.authorization.engine import AuthorizationEngine
from core.authorization.models import Permission
from core.inventory.engine import AssetInventory
from core.evidence.engine import EvidenceEngine
from core.analysis.engine import SecurityAnalysisEngine
from core.risk.engine import RiskEngine
from core.risk.models import RiskLevel
from core.reporting.models import SecurityReport


class ReportingEngine:

    def __init__(
        self,
        authorization: AuthorizationEngine,
        inventory: AssetInventory,
        evidence: EvidenceEngine,
    ):
        self._authorization = authorization
        self._inventory = inventory
        self._evidence = evidence
        self._analysis = SecurityAnalysisEngine(evidence)
        self._risk = RiskEngine()

    def generate(
        self,
        principal_id: str,
        evidence_id: str,
    ) -> SecurityReport:

        evidence = self._evidence.get_evidence(
            principal_id,
            evidence_id,
        )

        if evidence is None:
            raise PermissionError("Evidence unavailable")

        decision = self._authorization.authorize(
            principal_id,
            evidence.asset_id,
            Permission.GENERATE_REPORT,
        )

        if not decision.allowed:
            raise PermissionError("Report access denied")

        asset = self._inventory.get_asset(
            principal_id,
            evidence.asset_id,
        )

        if asset is None:
            raise PermissionError("Asset unavailable")

        findings = self._analysis.analyze_configuration(
            principal_id,
            evidence_id,
        )

        assessments = tuple(
            sorted(
                (
                    self._risk.assess(finding, asset)
                    for finding in findings
                ),
                key=lambda item: (-item.score, item.rule_id),
            )
        )

        overall_risk = (
            assessments[0].level
            if assessments
            else RiskLevel.INFO
        )

        return SecurityReport(
            report_id=str(uuid4()),
            asset_id=asset.asset_id,
            asset_name=asset.name,
            evidence_id=evidence_id,
            generated_by=principal_id,
            generated_at=datetime.now(timezone.utc),
            total_findings=len(assessments),
            overall_risk=overall_risk,
            assessments=assessments,
        )

    @staticmethod
    def to_json(report: SecurityReport) -> str:

        if not isinstance(report, SecurityReport):
            raise ValueError("Invalid report")

        payload = asdict(report)

        payload["generated_at"] = (
            report.generated_at.isoformat()
        )

        return json.dumps(
            payload,
            indent=2,
            ensure_ascii=True,
        )
