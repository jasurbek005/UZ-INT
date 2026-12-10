from core.analysis.strict_json import parse_strict_json

from core.analysis.models import Finding
from core.analysis.rules import RULES
from core.evidence.engine import EvidenceEngine
from core.evidence.models import EvidenceType


class SecurityAnalysisEngine:

    def __init__(self, evidence_engine: EvidenceEngine):
        self._evidence_engine = evidence_engine

    def analyze_configuration(
        self,
        principal_id: str,
        evidence_id: str,
    ) -> tuple[Finding, ...]:

        evidence = self._evidence_engine.get_evidence(
            principal_id,
            evidence_id,
        )

        if evidence is None:
            raise PermissionError("Evidence unavailable")

        if evidence.evidence_type != EvidenceType.CONFIGURATION:
            raise ValueError("Unsupported evidence type")

        try:
            configuration = parse_strict_json(evidence.content)
        except (
            UnicodeDecodeError,
            ValueError,
            RecursionError,
        ) as exc:
            raise ValueError("Invalid configuration") from exc

        if not isinstance(configuration, dict):
            raise ValueError("Configuration must be an object")

        expected_fields = {rule.field for rule in RULES}

        if set(configuration) != expected_fields:
            raise ValueError("Incomplete or unknown configuration fields")

        for value in configuration.values():
            if type(value) is not bool:
                raise ValueError("Configuration values must be boolean")

        findings = []

        for rule in RULES:
            if configuration[rule.field] is rule.insecure_value:
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        asset_id=evidence.asset_id,
                        evidence_id=evidence.evidence_id,
                        title=rule.title,
                        severity=rule.severity,
                        description=(
                            f"Configuration field {rule.field} "
                            "does not meet the baseline policy."
                        ),
                        recommendation=rule.recommendation,
                    )
                )

        return tuple(findings)
