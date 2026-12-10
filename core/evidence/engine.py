import hashlib
import hmac
import re

from datetime import datetime, timezone
from threading import Lock
from uuid import UUID, uuid4

from core.evidence.models import Evidence, EvidenceType
from core.authorization.engine import AuthorizationEngine
from core.authorization.models import Permission
from core.inventory.engine import AssetInventory
from security.policies.identifiers import valid_identifier
from security.audit.engine import AuditEngine
from security.audit.models import AuditAction, AuditOutcome
from security.audit.integration import AuditUnavailableError


class EvidenceEngine:

    MAX_EVIDENCE_SIZE = 1024 * 1024
    MAX_RECORDS = 100

    def __init__(
        self,
        authorization: AuthorizationEngine,
        inventory: AssetInventory,
        *,
        audit: AuditEngine | None = None,
    ):
        self._authorization = authorization
        self._inventory = inventory
        self._records: dict[str, Evidence] = {}
        self._lock = Lock()

        if audit is not None and type(audit) is not AuditEngine:
            raise ValueError("Invalid audit engine")

        self._audit = audit

    @staticmethod
    def _valid_evidence_id(value: object) -> bool:
        if type(value) is not str or len(value) != 36:
            return False

        try:
            parsed = UUID(value)
            return parsed.version == 4 and str(parsed) == value
        except (ValueError, TypeError, AttributeError):
            return False

    def _record_import(
        self,
        principal_id: str,
        asset_id: str,
        outcome: AuditOutcome,
    ) -> None:
        if self._audit is None:
            return

        try:
            self._audit.append(
                principal_id,
                asset_id,
                AuditAction.IMPORT_EVIDENCE,
                outcome,
            )
        except Exception as exc:
            raise AuditUnavailableError(
                "Evidence audit recording failed"
            ) from exc

    def import_evidence(
        self,
        principal_id: str,
        asset_id: str,
        evidence_type: EvidenceType,
        content: bytes,
    ) -> Evidence:

        if self._audit is not None:
            if not valid_identifier(principal_id):
                raise ValueError("Invalid principal ID")
            if not valid_identifier(asset_id):
                raise ValueError("Invalid asset ID")

        try:
            return self._import_evidence(
                principal_id,
                asset_id,
                evidence_type,
                content,
            )
        except AuditUnavailableError:
            raise
        except PermissionError:
            self._record_import(
                principal_id,
                asset_id,
                AuditOutcome.DENIED,
            )
            raise
        except Exception:
            self._record_import(
                principal_id,
                asset_id,
                AuditOutcome.FAILURE,
            )
            raise

    def _import_evidence(
        self,
        principal_id: str,
        asset_id: str,
        evidence_type: EvidenceType,
        content: bytes,
    ) -> Evidence:

        decision = self._authorization.authorize(
            principal_id,
            asset_id,
            Permission.IMPORT_EVIDENCE,
        )

        if not decision.allowed:
            raise PermissionError("Access denied")

        if self._inventory.get_asset(
            principal_id, asset_id
        ) is None:
            raise PermissionError("Asset unavailable")

        if not isinstance(evidence_type, EvidenceType):
            raise ValueError("Invalid evidence type")

        if type(content) is not bytes:
            raise ValueError("Invalid evidence content")

        if not content:
            raise ValueError("Empty evidence")

        if len(content) > self.MAX_EVIDENCE_SIZE:
            raise ValueError("Evidence too large")

        digest = hashlib.sha256(content).hexdigest()

        with self._lock:

            if len(self._records) >= self.MAX_RECORDS:
                raise ValueError("Evidence capacity exceeded")

            evidence_id = str(uuid4())

            if not self._valid_evidence_id(evidence_id):
                raise ValueError("Invalid generated evidence ID")

            if evidence_id in self._records:
                raise ValueError("Evidence ID collision")

            if not self._authorization.authorize(
                principal_id,
                asset_id,
                Permission.IMPORT_EVIDENCE,
            ).allowed:
                raise PermissionError("Access denied")

            if self._inventory.get_asset(
                principal_id, asset_id
            ) is None:
                raise PermissionError("Asset unavailable")

            evidence = Evidence(
                evidence_id=evidence_id,
                asset_id=asset_id,
                evidence_type=evidence_type,
                submitted_by=principal_id,
                created_at=datetime.now(timezone.utc),
                sha256=digest,
                size_bytes=len(content),
                content=content,
            )

            self._records[evidence_id] = evidence

            try:
                self._record_import(
                    principal_id,
                    asset_id,
                    AuditOutcome.SUCCESS,
                )
            except BaseException:
                del self._records[evidence_id]
                raise

            return evidence

    def get_evidence(
        self,
        principal_id: str,
        evidence_id: str,
    ) -> Evidence | None:

        if not valid_identifier(principal_id):
            return None

        if not self._valid_evidence_id(evidence_id):
            return None

        with self._lock:
            evidence = self._records.get(evidence_id)

        if evidence is None:
            return None

        if not self._authorization.authorize(
            principal_id,
            evidence.asset_id,
            Permission.ANALYZE_EVIDENCE,
        ).allowed:
            return None

        if self._inventory.get_asset(
            principal_id, evidence.asset_id
        ) is None:
            return None

        if evidence.evidence_id != evidence_id:
            raise ValueError("Evidence ID mismatch")

        if not self.verify_integrity(evidence):
            raise ValueError("Evidence integrity failure")

        return evidence

    @staticmethod
    def verify_integrity(evidence: Evidence) -> bool:

        if type(evidence) is not Evidence:
            return False

        if not EvidenceEngine._valid_evidence_id(
            evidence.evidence_id
        ):
            return False

        if not valid_identifier(evidence.asset_id):
            return False

        if not valid_identifier(evidence.submitted_by):
            return False

        if not isinstance(evidence.evidence_type, EvidenceType):
            return False

        if type(evidence.created_at) is not datetime:
            return False

        try:
            if evidence.created_at.utcoffset() is None:
                return False
        except (TypeError, ValueError, OverflowError):
            return False

        if type(evidence.content) is not bytes:
            return False

        if not evidence.content:
            return False

        if len(evidence.content) > EvidenceEngine.MAX_EVIDENCE_SIZE:
            return False

        if type(evidence.size_bytes) is not int:
            return False

        if len(evidence.content) != evidence.size_bytes:
            return False

        if type(evidence.sha256) is not str:
            return False

        if re.fullmatch(
            r"[0-9a-f]{64}", evidence.sha256
        ) is None:
            return False

        calculated = hashlib.sha256(
            evidence.content
        ).hexdigest()

        return hmac.compare_digest(
            calculated,
            evidence.sha256,
        )
