from core.analysis.models import Finding, Severity
from core.inventory.models import Asset, Criticality
from core.risk.models import RiskAssessment, RiskLevel


SEVERITY_WEIGHTS = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

CRITICALITY_WEIGHTS = {
    Criticality.LOW: 1,
    Criticality.MEDIUM: 2,
    Criticality.HIGH: 3,
    Criticality.CRITICAL: 4,
}


class RiskEngine:

    @staticmethod
    def classify(score: int) -> RiskLevel:

        if type(score) is not int or not 0 <= score <= 16:
            raise ValueError("Invalid risk score")

        if score == 0:
            return RiskLevel.INFO

        if score <= 3:
            return RiskLevel.LOW

        if score <= 7:
            return RiskLevel.MEDIUM

        if score <= 11:
            return RiskLevel.HIGH

        return RiskLevel.CRITICAL

    def assess(
        self,
        finding: Finding,
        asset: Asset,
    ) -> RiskAssessment:

        if not isinstance(finding, Finding):
            raise ValueError("Invalid finding")

        if not isinstance(asset, Asset):
            raise ValueError("Invalid asset")

        if finding.asset_id != asset.asset_id:
            raise ValueError("Asset mismatch")

        if not isinstance(finding.severity, Severity):
            raise ValueError("Invalid severity")

        score = (
            SEVERITY_WEIGHTS[finding.severity]
            * CRITICALITY_WEIGHTS[asset.criticality]
        )

        return RiskAssessment(
            rule_id=finding.rule_id,
            asset_id=asset.asset_id,
            evidence_id=finding.evidence_id,
            score=score,
            level=self.classify(score),
            recommendation=finding.recommendation,
        )
