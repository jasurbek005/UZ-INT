"""Verification of in-memory audit append receipts."""

from security.audit.engine import AuditEngine
from security.audit.models import (
    AuditAction,
    AuditOutcome,
    AuditRecord,
)
from security.audit.integration import AuditUnavailableError
from security.policies.identifiers import valid_identifier


def verify_audit_receipt(
    audit: AuditEngine,
    record: AuditRecord,
    principal_id: str,
    resource_id: str,
    action: AuditAction,
    outcome: AuditOutcome,
) -> None:
    """Reject invalid or unpersisted in-memory receipts."""

    try:
        if type(audit) is not AuditEngine:
            raise ValueError("Invalid audit engine")

        if type(record) is not AuditRecord:
            raise ValueError("Invalid audit receipt")

        if not valid_identifier(principal_id):
            raise ValueError("Invalid principal")

        if not valid_identifier(resource_id):
            raise ValueError("Invalid resource")

        if type(action) is not AuditAction:
            raise ValueError("Invalid action")

        if type(outcome) is not AuditOutcome:
            raise ValueError("Invalid outcome")

        if (
            record.principal_id != principal_id
            or record.asset_id != resource_id
            or record.action is not action
            or record.outcome is not outcome
        ):
            raise ValueError("Audit receipt mismatch")

        if type(record.sequence) is not int:
            raise ValueError("Invalid sequence")

        snapshot = audit.records()

        if type(snapshot) is not tuple:
            raise ValueError("Invalid audit snapshot")

        if not 1 <= record.sequence <= len(snapshot):
            raise ValueError("Missing audit receipt")

        stored = snapshot[record.sequence - 1]

        if type(stored) is not AuditRecord:
            raise ValueError("Invalid stored record")

        if stored != record:
            raise ValueError("Stored receipt mismatch")

        if AuditEngine.verify_chain(snapshot) is not True:
            raise ValueError("Invalid audit chain")

    except Exception:
        raise AuditUnavailableError(
            "Audit receipt verification failed"
        ) from None
