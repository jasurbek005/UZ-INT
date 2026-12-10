from core.analysis.strict_json import parse_strict_json

from core.analysis.models import Finding
from core.analysis.rules import RULES
from core.evidence.engine import EvidenceEngine
from core.evidence.models import Evidence, EvidenceType
from security.audit.engine import AuditEngine
from security.audit.models import AuditAction, AuditOutcome
from security.audit.integration import AuditUnavailableError
from security.policies.identifiers import valid_identifier


class SecurityAnalysisEngine:

    UNRESOLVED_ASSET = "unresolved-asset"

    def __init__(
        self,
        evidence_engine: EvidenceEngine,
        *,
        audit: AuditEngine | None = None,
    ):
        self._evidence_engine = evidence_engine

        if audit is not None and type(audit) is not AuditEngine:
            raise ValueError("Invalid audit engine")

        self._audit = audit

    def _record_analysis(self, principal_id, asset_id, outcome):
        if self._audit is None:
            return

        try:
            self._audit.append(
                principal_id,
                asset_id,
                AuditAction.ANALYZE_EVIDENCE,
                outcome,
            )
        except Exception as exc:
            raise AuditUnavailableError(
                "Analysis audit recording failed"
            ) from exc

    def analyze_configuration(
        self,
        principal_id: str,
        evidence_id: str,
    ) -> tuple[Finding, ...]:

        if self._audit is not None:
            if not valid_identifier(principal_id):
                raise ValueError("Invalid principal ID")

        asset_id = self.UNRESOLVED_ASSET

        try:
            evidence = self._evidence_engine.get_evidence(
                principal_id,
                evidence_id,
            )

            if evidence is None:
                raise PermissionError("Evidence unavailable")

            asset_id = evidence.asset_id
            findings = self._analyze_evidence(evidence)

        except AuditUnavailableError:
            raise

        except PermissionError:
            self._record_analysis(
                principal_id, asset_id, AuditOutcome.DENIED
            )
            raise

        except Exception:
            self._record_analysis(
                principal_id, asset_id, AuditOutcome.FAILURE
            )
            raise

        self._record_analysis(
            principal_id, asset_id, AuditOutcome.SUCCESS
        )

        return findings

    def _analyze_evidence(
        self,
        evidence: Evidence,
    ) -> tuple[Finding, ...]:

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
