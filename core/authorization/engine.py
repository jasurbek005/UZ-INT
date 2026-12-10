from datetime import datetime, timezone

from core.authorization.models import (
    AuthorizationGrant,
    AuthorizationDecision,
    Permission,
)

from security.policies.identifiers import valid_identifier


class AuthorizationEngine:

    def __init__(
        self,
        grants: tuple[AuthorizationGrant, ...] = (),
    ):
        self._grants = tuple(
            grant
            for grant in grants
            if self._valid_grant(grant)
        )

    @staticmethod
    def _valid_grant(grant: object) -> bool:

        if type(grant) is not AuthorizationGrant:
            return False

        if not valid_identifier(grant.principal_id):
            return False

        if not valid_identifier(grant.asset_id):
            return False

        if type(grant.permissions) is not frozenset:
            return False

        if not grant.permissions:
            return False

        if not all(
            isinstance(item, Permission)
            for item in grant.permissions
        ):
            return False

        if type(grant.expires_at) is not datetime:
            return False

        try:
            if grant.expires_at.utcoffset() is None:
                return False

            grant.expires_at.astimezone(timezone.utc)

        except (TypeError, ValueError, OverflowError):
            return False

        return True

    @staticmethod
    def _now() -> datetime:
        return datetime.now(timezone.utc)

    def authorize(
        self,
        principal_id: str,
        asset_id: str,
        permission: Permission,
    ) -> AuthorizationDecision:

        if not valid_identifier(principal_id):
            return AuthorizationDecision(
                False, "INVALID_PRINCIPAL"
            )

        if not valid_identifier(asset_id):
            return AuthorizationDecision(
                False, "INVALID_ASSET"
            )

        if not isinstance(permission, Permission):
            return AuthorizationDecision(
                False, "INVALID_PERMISSION"
            )

        now = self._now()

        for grant in self._grants:

            if grant.principal_id != principal_id:
                continue

            if grant.asset_id != asset_id:
                continue

            try:
                expires_at = grant.expires_at.astimezone(
                    timezone.utc
                )

                if expires_at <= now:
                    continue

            except (TypeError, ValueError, OverflowError):
                continue

            if permission not in grant.permissions:
                continue

            return AuthorizationDecision(
                True, "AUTHORIZED"
            )

        return AuthorizationDecision(
            False, "NO_VALID_GRANT"
        )
