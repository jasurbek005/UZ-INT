import hashlib
import hmac
from datetime import datetime, timezone
from uuid import uuid4

from core.evidence.models import Evidence, EvidenceType
from core.authorization.engine import AuthorizationEngine
from core.authorization.models import Permission
from core.inventory.engine import AssetInventory


class EvidenceEngine:

    MAX_EVIDENCE_SIZE = 1024 * 1024
    MAX_RECORDS = 100

    def __init__(
        self,
        authorization: AuthorizationEngine,
        inventory: AssetInventory,
    ):
        self._authorization = authorization
        self._inventory = inventory
        self._records: dict[str, Evidence] = {}

    def import_evidence(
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

        if not isinstance(content, bytes):
            raise ValueError("Invalid evidence content")

        if not content:
            raise ValueError("Empty evidence")

        if len(content) > self.MAX_EVIDENCE_SIZE:
            raise ValueError("Evidence too large")

        if len(self._records) >= self.MAX_RECORDS:
            raise ValueError("Evidence capacity exceeded")

        evidence = Evidence(
            evidence_id=str(uuid4()),
            asset_id=asset_id,
            evidence_type=evidence_type,
            submitted_by=principal_id,
            created_at=datetime.now(timezone.utc),
            sha256=hashlib.sha256(content).hexdigest(),
            size_bytes=len(content),
            content=content,
        )

        self._records[evidence.evidence_id] = evidence

        return evidence

    def get_evidence(
        self,
        principal_id: str,
        evidence_id: str,
    ) -> Evidence | None:

        if not isinstance(evidence_id, str):
            return None

        evidence = self._records.get(evidence_id)

        if evidence is None:
            return None

        decision = self._authorization.authorize(
            principal_id,
            evidence.asset_id,
            Permission.ANALYZE_EVIDENCE,
        )

        if not decision.allowed:
            return None

        if self._inventory.get_asset(
            principal_id, evidence.asset_id
        ) is None:
            return None

        if not self.verify_integrity(evidence):
            raise ValueError("Evidence integrity failure")

        return evidence

    @staticmethod
    def verify_integrity(evidence: Evidence) -> bool:

        if not isinstance(evidence, Evidence):
            return False

        if not isinstance(evidence.content, bytes):
            return False

        if not isinstance(evidence.sha256, str):
            return False

        if len(evidence.content) != evidence.size_bytes:
            return False

        calculated = hashlib.sha256(
            evidence.content
        ).hexdigest()

        try:
            return hmac.compare_digest(
                calculated,
                evidence.sha256,
            )
        except TypeError:
            return False
