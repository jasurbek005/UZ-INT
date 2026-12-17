"""Offline source authorization policy.

Grants must originate from trusted provisioning.
This module does not authenticate principals,
mutate source state or enable external transport.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from types import MappingProxyType

from security.policies.identifiers import valid_identifier

from core.intelligence.sources.models import (
    SourceStatus,
)

from core.intelligence.sources.registry import (
    SourceRegistry,
)

from core.intelligence.sources.lifecycle import (
    is_transition_allowed,
)


class SourcePermission(str, Enum):
    VIEW_SOURCE = "view_source"
    APPROVE_SOURCE = "approve_source"
    SUSPEND_SOURCE = "suspend_source"
    REVOKE_SOURCE = "revoke_source"
    USE_OFFLINE_SOURCE = "use_offline_source"


def valid_utc(value):
    return (
        type(value) is datetime
        and value.tzinfo is timezone.utc
        and value.fold == 0
    )


MAX_GRANT_LIFETIME = timedelta(days=30)


@dataclass(frozen=True, slots=True)
class SourceGrant:
    principal_id: str
    source_id: str
    permissions: frozenset[SourcePermission]
    created_at: datetime
    expires_at: datetime

    def __post_init__(self):
        if not valid_identifier(self.principal_id):
            raise ValueError("Invalid principal")

        if not valid_identifier(self.source_id):
            raise ValueError("Invalid source")

        if type(self.permissions) is not frozenset:
            raise ValueError("Invalid permissions")

        if not self.permissions:
            raise ValueError("Empty permissions")

        if not all(
            type(item) is SourcePermission
            for item in self.permissions
        ):
            raise ValueError("Invalid permission")

        if not valid_utc(self.created_at):
            raise ValueError("Invalid creation time")

        if not valid_utc(self.expires_at):
            raise ValueError("Invalid expiration time")

        if self.expires_at <= self.created_at:
            raise ValueError("Invalid grant lifetime")

        if self.expires_at - self.created_at > MAX_GRANT_LIFETIME:
            raise ValueError("Grant lifetime exceeded")


_TRANSITION_PERMISSIONS = MappingProxyType({
    SourceStatus.APPROVED:
        SourcePermission.APPROVE_SOURCE,

    SourceStatus.SUSPENDED:
        SourcePermission.SUSPEND_SOURCE,

    SourceStatus.REVOKED:
        SourcePermission.REVOKE_SOURCE,
})


class SourceAuthorizationEngine:

    MAX_GRANTS = 1024

    def __init__(
        self,
        registry: SourceRegistry,
        grants: tuple[SourceGrant, ...] = (),
    ):
        if type(registry) is not SourceRegistry:
            raise ValueError("Invalid registry")

        if type(grants) is not tuple:
            raise ValueError("Invalid grants")

        if len(grants) > self.MAX_GRANTS:
            raise ValueError("Grant capacity exceeded")

        seen = set()

        for grant in grants:
            if type(grant) is not SourceGrant:
                raise ValueError("Invalid grant")

            if registry.get_source(grant.source_id) is None:
                raise ValueError("Unknown grant source")

            if grant in seen:
                raise ValueError("Duplicate grant")

            seen.add(grant)

        self._registry = registry
        self._grants = grants

    def _now(self):
        return datetime.now(timezone.utc)

    def authorize(
        self,
        principal_id: str,
        source_id: str,
        permission: SourcePermission,
    ) -> bool:

        if not valid_identifier(principal_id):
            return False

        if not valid_identifier(source_id):
            return False

        if type(permission) is not SourcePermission:
            return False

        source = self._registry.get_source(source_id)

        if source is None:
            return False

        if permission is SourcePermission.USE_OFFLINE_SOURCE:
            if not self._registry.is_offline_eligible(source_id):
                return False

        try:
            now = self._now()
        except Exception:
            return False

        if not valid_utc(now):
            return False

        return any(
            grant.principal_id == principal_id
            and grant.source_id == source_id
            and permission in grant.permissions
            and grant.created_at <= now < grant.expires_at
            for grant in self._grants
        )

    def authorize_transition(
        self,
        principal_id: str,
        source_id: str,
        target: SourceStatus,
    ) -> bool:

        if type(target) is not SourceStatus:
            return False

        source = self._registry.get_source(source_id)

        if source is None:
            return False

        if not is_transition_allowed(
            source.status,
            target,
        ):
            return False

        # External providers cannot be approved
        # during the offline development phase.
        if target is SourceStatus.APPROVED:
            from core.intelligence.sources.models import (
                TransportType,
            )

            if source.transport is not TransportType.OFFLINE:
                return False

        permission = _TRANSITION_PERMISSIONS.get(target)

        if permission is None:
            return False

        return self.authorize(
            principal_id,
            source_id,
            permission,
        )
