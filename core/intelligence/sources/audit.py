"""Mandatory audit boundary for offline source decisions.

This adapter does not authenticate principals,
mutate source state or activate external providers.
"""

from types import MappingProxyType

from core.intelligence.sources.authorization import (
    SourceAuthorizationEngine,
    SourcePermission,
)

from core.intelligence.sources.models import (
    SourceStatus,
)

from security.audit.engine import AuditEngine

from security.audit.integration import (
    AuditUnavailableError,
)

from security.audit.models import (
    AuditAction,
    AuditOutcome,
)

from security.policies.identifiers import (
    valid_identifier,
)


_PERMISSION_ACTIONS = MappingProxyType({
    SourcePermission.VIEW_SOURCE:
        AuditAction.SOURCE_VIEW,

    SourcePermission.APPROVE_SOURCE:
        AuditAction.SOURCE_APPROVAL,

    SourcePermission.SUSPEND_SOURCE:
        AuditAction.SOURCE_SUSPENSION,

    SourcePermission.REVOKE_SOURCE:
        AuditAction.SOURCE_REVOCATION,

    SourcePermission.USE_OFFLINE_SOURCE:
        AuditAction.SOURCE_OFFLINE_USE,
})


_TRANSITION_ACTIONS = MappingProxyType({
    SourceStatus.APPROVED:
        AuditAction.SOURCE_APPROVAL,

    SourceStatus.SUSPENDED:
        AuditAction.SOURCE_SUSPENSION,

    SourceStatus.REVOKED:
        AuditAction.SOURCE_REVOCATION,
})


class SourceAuditIntegration:
    """Audited, read-only source authorization."""

    def __init__(
        self,
        authorization: SourceAuthorizationEngine,
        audit: AuditEngine,
    ):
        if type(authorization) is not SourceAuthorizationEngine:
            raise ValueError("Invalid authorization engine")

        if type(audit) is not AuditEngine:
            raise ValueError("Invalid audit engine")

        self._authorization = authorization
        self._audit = audit

    @staticmethod
    def _validate_identifiers(
        principal_id: str,
        source_id: str,
    ) -> None:

        if not valid_identifier(principal_id):
            raise ValueError("Invalid principal identifier")

        if not valid_identifier(source_id):
            raise ValueError("Invalid source identifier")

    def _record(
        self,
        principal_id: str,
        source_id: str,
        action: AuditAction,
        outcome: AuditOutcome,
    ) -> None:

        try:
            self._audit.append(
                principal_id,
                source_id,
                action,
                outcome,
            )

        except Exception:
            raise AuditUnavailableError(
                "Source audit recording failed"
            ) from None

    def _evaluate(
        self,
        principal_id: str,
        source_id: str,
        action: AuditAction,
        policy,
        *args,
    ) -> bool:

        try:
            decision = policy(*args)

            if type(decision) is not bool:
                raise RuntimeError(
                    "Invalid authorization decision"
                )

        except Exception:
            self._record(
                principal_id,
                source_id,
                action,
                AuditOutcome.FAILURE,
            )

            raise

        outcome = (
            AuditOutcome.SUCCESS
            if decision
            else AuditOutcome.DENIED
        )

        self._record(
            principal_id,
            source_id,
            action,
            outcome,
        )

        return decision

    def authorize(
        self,
        principal_id: str,
        source_id: str,
        permission: SourcePermission,
    ) -> bool:

        self._validate_identifiers(
            principal_id,
            source_id,
        )

        if type(permission) is not SourcePermission:
            raise ValueError("Invalid source permission")

        transition_targets = {
            SourcePermission.APPROVE_SOURCE:
                SourceStatus.APPROVED,
            SourcePermission.SUSPEND_SOURCE:
                SourceStatus.SUSPENDED,
            SourcePermission.REVOKE_SOURCE:
                SourceStatus.REVOKED,
        }

        target = transition_targets.get(permission)

        if target is not None:
            return self.authorize_transition(
                principal_id,
                source_id,
                target,
            )

        action = _PERMISSION_ACTIONS[permission]

        return self._evaluate(
            principal_id,
            source_id,
            action,
            self._authorization.authorize,
            principal_id,
            source_id,
            permission,
        )

    def authorize_transition(
        self,
        principal_id: str,
        source_id: str,
        target: SourceStatus,
    ) -> bool:

        self._validate_identifiers(
            principal_id,
            source_id,
        )

        if type(target) is not SourceStatus:
            raise ValueError("Invalid source status")

        action = _TRANSITION_ACTIONS.get(
            target,
            AuditAction.SOURCE_AUTHORIZATION,
        )

        return self._evaluate(
            principal_id,
            source_id,
            action,
            self._authorization.authorize_transition,
            principal_id,
            source_id,
            target,
        )
