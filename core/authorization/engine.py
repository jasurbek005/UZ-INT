from datetime import datetime, timezone

from core.authorization.models import (
    AuthorizationGrant,
    AuthorizationDecision,
    Permission,
)


class AuthorizationEngine:

    def __init__(
        self,
        grants: tuple[AuthorizationGrant, ...] = ()
    ):
        self._grants = tuple(grants)

    def authorize(
        self,
        principal_id: str,
        asset_id: str,
        permission: Permission,
    ) -> AuthorizationDecision:

        if not isinstance(principal_id, str):
            return AuthorizationDecision(False, "INVALID_PRINCIPAL")

        if not isinstance(asset_id, str):
            return AuthorizationDecision(False, "INVALID_ASSET")

        if not principal_id.strip() or not asset_id.strip():
            return AuthorizationDecision(False, "INVALID_INPUT")

        if not isinstance(permission, Permission):
            return AuthorizationDecision(False, "INVALID_PERMISSION")

        now = datetime.now(timezone.utc)

        for grant in self._grants:

            if not isinstance(grant, AuthorizationGrant):
                continue

            if grant.principal_id != principal_id:
                continue

            if grant.asset_id != asset_id:
                continue

            if not isinstance(grant.expires_at, datetime):
                continue

            if grant.expires_at.utcoffset() is None:
                continue

            if grant.expires_at <= now:
                continue

            if not isinstance(grant.permissions, frozenset):
                continue

            if not all(
                isinstance(item, Permission)
                for item in grant.permissions
            ):
                continue

            if permission not in grant.permissions:
                continue

            return AuthorizationDecision(
                True,
                "AUTHORIZED"
            )

        return AuthorizationDecision(
            False,
            "NO_VALID_GRANT"
        )
