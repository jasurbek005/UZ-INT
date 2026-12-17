import json

from dataclasses import asdict
from datetime import datetime, timezone
from uuid import uuid4

from core.authorization.engine import AuthorizationEngine
from core.authorization.models import Permission
from core.inventory.engine import AssetInventory
from core.evidence.engine import EvidenceEngine
from core.analysis.engine import SecurityAnalysisEngine
from core.analysis.models import Finding
from core.risk.engine import RiskEngine
from core.risk.models import RiskLevel
from core.reporting.models import SecurityReport

from security.audit.engine import AuditEngine
from security.audit.models import AuditAction, AuditOutcome
from security.audit.integration import AuditUnavailableError
from security.policies.identifiers import valid_identifier


class ReportingEngine:

    UNRESOLVED_ASSET = SecurityAnalysisEngine.UNRESOLVED_ASSET

    def __init__(
        self,
        authorization: AuthorizationEngine,
        inventory: AssetInventory,
        evidence: EvidenceEngine,
        *,
        audit: AuditEngine | None = None,
    ):
        if audit is not None and type(audit) is not AuditEngine:
            raise ValueError("Invalid audit engine")

        self._authorization = authorization
        self._inventory = inventory
        self._evidence = evidence
        self._audit = audit

        self._analysis = SecurityAnalysisEngine(
            evidence,
            audit=audit,
        )

        self._risk = RiskEngine()

    def _record(
        self,
        principal_id,
        asset_id,
        action,
        outcome,
    ):
        if self._audit is None:
            return

        try:
            self._audit.append(
                principal_id,
                asset_id,
                action,
                outcome,
            )
        except Exception as exc:
            raise AuditUnavailableError(
                "Reporting audit recording failed"
            ) from exc

    def _require_report_permissions(
        self,
        principal_id,
        asset_id,
    ):
        for permission in (
            Permission.VIEW_ASSET,
            Permission.ANALYZE_EVIDENCE,
            Permission.GENERATE_REPORT,
        ):
            decision = self._authorization.authorize(
                principal_id,
                asset_id,
                permission,
            )

            if not decision.allowed:
                raise PermissionError("Report access denied")

    def _assess_batch(
        self,
        principal_id,
        asset,
        evidence_id,
        findings,
    ):
        try:
            for finding in findings:
                if type(finding) is not Finding:
                    raise ValueError("Invalid finding")

                if finding.asset_id != asset.asset_id:
                    raise ValueError("Finding asset mismatch")

                if finding.evidence_id != evidence_id:
                    raise ValueError("Finding evidence mismatch")

            assessments = tuple(
                sorted(
                    (
                        self._risk.assess(finding, asset)
                        for finding in findings
                    ),
                    key=lambda item: (
                        -item.score,
                        item.rule_id,
                    ),
                )
            )

        except AuditUnavailableError:
            raise

        except Exception:
            self._record(
                principal_id,
                asset.asset_id,
                AuditAction.ASSESS_RISK,
                AuditOutcome.FAILURE,
            )
            raise

        self._record(
            principal_id,
            asset.asset_id,
            AuditAction.ASSESS_RISK,
            AuditOutcome.SUCCESS,
        )

        return assessments

    def generate(
        self,
        principal_id: str,
        evidence_id: str,
    ) -> SecurityReport:

        if self._audit is not None:
            if not valid_identifier(principal_id):
                raise ValueError("Invalid principal ID")

        asset_id = self.UNRESOLVED_ASSET

        try:
            evidence = self._evidence.get_evidence(
                principal_id,
                evidence_id,
            )

            if evidence is None:
                raise PermissionError("Evidence unavailable")

            asset_id = evidence.asset_id

            self._require_report_permissions(
                principal_id,
                asset_id,
            )

            asset = self._inventory.get_asset(
                principal_id,
                asset_id,
            )

            if asset is None:
                raise PermissionError("Asset unavailable")

            if asset.asset_id != asset_id:
                raise ValueError("Asset mismatch")

            findings = self._analysis.analyze_configuration(
                principal_id,
                evidence_id,
            )

            assessments = self._assess_batch(
                principal_id,
                asset,
                evidence_id,
                findings,
            )

            overall_risk = (
                assessments[0].level
                if assessments
                else RiskLevel.INFO
            )

            report = SecurityReport(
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

            self._require_report_permissions(
                principal_id,
                asset_id,
            )

        except AuditUnavailableError:
            raise

        except PermissionError:
            self._record(
                principal_id,
                asset_id,
                AuditAction.GENERATE_REPORT,
                AuditOutcome.DENIED,
            )
            raise

        except Exception:
            self._record(
                principal_id,
                asset_id,
                AuditAction.GENERATE_REPORT,
                AuditOutcome.FAILURE,
            )
            raise

        self._record(
            principal_id,
            asset_id,
            AuditAction.GENERATE_REPORT,
            AuditOutcome.SUCCESS,
        )

        return report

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
