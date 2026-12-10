from core.authorization.engine import AuthorizationEngine
from core.authorization.models import (
    AuthorizationDecision,
    Permission,
)
from core.inventory.engine import AssetInventory
from core.inventory.models import Asset

from security.audit.engine import AuditEngine
from security.audit.models import AuditAction, AuditOutcome
from security.policies.identifiers import valid_identifier


class AuditUnavailableError(RuntimeError):
    pass


class AuditIntegration:

    def __init__(
        self,
        audit: AuditEngine,
        authorization: AuthorizationEngine,
        inventory: AssetInventory,
    ):
        self._audit = audit
        self._authorization = authorization
        self._inventory = inventory

    @staticmethod
    def _validate_identifiers(
        principal_id: str,
        asset_id: str,
    ) -> None:

        if not valid_identifier(principal_id):
            raise ValueError("Invalid principal ID")

        if not valid_identifier(asset_id):
            raise ValueError("Invalid asset ID")

    def _record(
        self,
        principal_id: str,
        asset_id: str,
        action: AuditAction,
        outcome: AuditOutcome,
    ) -> None:

        try:
            self._audit.append(
                principal_id,
                asset_id,
                action,
                outcome,
            )
        except Exception as exc:
            raise AuditUnavailableError(
                "Audit recording failed"
            ) from exc

    def authorize(
        self,
        principal_id: str,
        asset_id: str,
        permission: Permission,
    ) -> AuthorizationDecision:

        self._validate_identifiers(
            principal_id, asset_id
        )

        try:
            decision = self._authorization.authorize(
                principal_id,
                asset_id,
                permission,
            )
        except Exception:
            self._record(
                principal_id,
                asset_id,
                AuditAction.AUTHORIZATION,
                AuditOutcome.FAILURE,
            )
            raise

        self._record(
            principal_id,
            asset_id,
            AuditAction.AUTHORIZATION,
            AuditOutcome.SUCCESS
            if decision.allowed
            else AuditOutcome.DENIED,
        )

        return decision

    def view_asset(
        self,
        principal_id: str,
        asset_id: str,
    ) -> Asset | None:

        self._validate_identifiers(
            principal_id, asset_id
        )

        try:
            asset = self._inventory.get_asset(
                principal_id,
                asset_id,
            )
        except Exception:
            self._record(
                principal_id,
                asset_id,
                AuditAction.VIEW_ASSET,
                AuditOutcome.FAILURE,
            )
            raise

        self._record(
            principal_id,
            asset_id,
            AuditAction.VIEW_ASSET,
            AuditOutcome.SUCCESS
            if asset is not None
            else AuditOutcome.DENIED,
        )

        return asset
