"""Authorized internal service for synthetic breach metadata.

Dependencies and principal identifiers must originate
from trusted application provisioning.
"""

from dataclasses import replace
from datetime import datetime, timezone

from core.authorization.engine import AuthorizationEngine
from core.authorization.models import (
    AuthorizationDecision,
    Permission,
)

from core.inventory.engine import AssetInventory
from core.inventory.models import Asset

from core.intelligence.sources.registry import SourceRegistry
from core.intelligence.sources.authorization import (
    SourceAuthorizationEngine,
    SourcePermission,
)
from core.intelligence.sources.audit import (
    SourceAuditIntegration,
)

from core.intelligence.breach.models import (
    BreachEvent,
    BreachQueryResult,
    EvidenceStatus,
    ExposureSummary,
    ProviderStatus,
    require_identifier,
)

from core.intelligence.breach.provider import (
    OfflineBreachProvider,
)

from security.audit.engine import AuditEngine
from security.audit.integration import (
    AuditUnavailableError,
)
from security.audit.models import (
    AuditAction,
    AuditOutcome,
    AuditRecord,
)


class BreachServiceError(RuntimeError):
    """Sanitized internal breach operation failure."""


class AuthorizedBreachService:
    """Fail-closed service for approved offline sources."""

    def __init__(
        self,
        authorization: AuthorizationEngine,
        inventory: AssetInventory,
        registry: SourceRegistry,
        source_authorization: SourceAuthorizationEngine,
        provider: OfflineBreachProvider,
        audit: AuditEngine,
    ):
        dependencies = (
            (authorization, AuthorizationEngine),
            (inventory, AssetInventory),
            (registry, SourceRegistry),
            (
                source_authorization,
                SourceAuthorizationEngine,
            ),
            (provider, OfflineBreachProvider),
            (audit, AuditEngine),
        )

        for dependency, expected_type in dependencies:
            if type(dependency) is not expected_type:
                raise ValueError(
                    "Invalid service dependency"
                )

        if inventory._authorization is not authorization:
            raise ValueError(
                "Inventory authorization mismatch"
            )

        if source_authorization._registry is not registry:
            raise ValueError(
                "Source registry mismatch"
            )

        if not registry.is_offline_eligible(
            provider.source_id
        ):
            raise ValueError(
                "Provider source is not approved"
            )

        self._authorization = authorization
        self._inventory = inventory
        self._registry = registry
        self._provider = provider
        self._source_id = provider.source_id
        self._audit = audit

        self._source_audit = SourceAuditIntegration(
            source_authorization,
            audit,
        )

    def _record(
        self,
        principal_id: str,
        asset_id: str,
        outcome: AuditOutcome,
    ) -> None:

        try:
            record = self._audit.append(
                principal_id,
                asset_id,
                AuditAction.BREACH_QUERY,
                outcome,
            )

            if type(record) is not AuditRecord:
                raise RuntimeError(
                    "Invalid audit record"
                )

            if (
                record.principal_id != principal_id
                or record.asset_id != asset_id
                or record.action is not AuditAction.BREACH_QUERY
                or record.outcome is not outcome
            ):
                raise RuntimeError(
                    "Audit record mismatch"
                )

        except Exception:
            raise AuditUnavailableError(
                "Breach audit recording failed"
            ) from None

    def _require_access(
        self,
        principal_id: str,
        asset_id: str,
        source_id: str,
    ) -> None:

        for permission in (
            Permission.VIEW_ASSET,
            Permission.QUERY_BREACH,
        ):
            decision = self._authorization.authorize(
                principal_id,
                asset_id,
                permission,
            )

            if type(decision) is not AuthorizationDecision:
                raise BreachServiceError(
                    "Invalid authorization decision"
                )

            if type(decision.allowed) is not bool:
                raise BreachServiceError(
                    "Invalid authorization state"
                )

            if not decision.allowed:
                raise PermissionError(
                    "Breach access denied"
                )

        asset = self._inventory.get_asset(
            principal_id,
            asset_id,
        )

        if (
            type(asset) is not Asset
            or asset.asset_id != asset_id
            or asset.environment != "laboratory"
        ):
            raise PermissionError(
                "Breach access denied"
            )

        if (
            source_id != self._source_id
            or source_id != self._provider.source_id
            or not self._registry.is_offline_eligible(
                source_id
            )
        ):
            raise PermissionError(
                "Breach access denied"
            )

        allowed = self._source_audit.authorize(
            principal_id,
            source_id,
            SourcePermission.USE_OFFLINE_SOURCE,
        )

        if allowed is not True:
            raise PermissionError(
                "Breach access denied"
            )

    @staticmethod
    def _validate_result(
        result: BreachQueryResult,
        asset_id: str,
        source_id: str,
    ) -> BreachQueryResult:

        if type(result) is not BreachQueryResult:
            raise BreachServiceError(
                "Invalid provider result"
            )

        if (
            result.asset_id != asset_id
            or result.source_id != source_id
        ):
            raise BreachServiceError(
                "Provider scope mismatch"
            )

        if type(result.events) is not tuple:
            raise BreachServiceError(
                "Invalid event collection"
            )

        if len(result.events) > BreachQueryResult.MAX_EVENTS:
            raise BreachServiceError(
                "Event capacity exceeded"
            )

        validated_events = []

        for event in result.events:
            if type(event) is not BreachEvent:
                raise BreachServiceError(
                    "Invalid breach event"
                )

            if event.evidence_status is not EvidenceStatus.UNVERIFIED:
                raise BreachServiceError(
                    "Invalid synthetic evidence status"
                )

            if type(event.exposures) is not tuple:
                raise BreachServiceError(
                    "Invalid exposure collection"
                )

            if not 1 <= len(event.exposures) <= 10:
                raise BreachServiceError(
                    "Invalid exposure capacity"
                )

            exposures = []

            for exposure in event.exposures:
                if type(exposure) is not ExposureSummary:
                    raise BreachServiceError(
                        "Invalid exposure summary"
                    )

                exposures.append(replace(exposure))

            validated_events.append(
                replace(
                    event,
                    exposures=tuple(exposures),
                )
            )

        validated = replace(
            result,
            events=tuple(validated_events),
        )

        if validated.checked_at > datetime.now(timezone.utc):
            raise BreachServiceError(
                "Invalid provider timestamp"
            )

        if validated.status is ProviderStatus.ACCESS_DENIED:
            raise PermissionError(
                "Breach access denied"
            )

        return validated

    def query(
        self,
        principal_id: str,
        asset_id: str,
        source_id: str,
    ) -> BreachQueryResult:

        require_identifier(principal_id)
        require_identifier(asset_id)
        require_identifier(source_id)

        try:
            self._require_access(
                principal_id,
                asset_id,
                source_id,
            )

            result = self._provider.query(asset_id)

            result = self._validate_result(
                result,
                asset_id,
                source_id,
            )

            self._require_access(
                principal_id,
                asset_id,
                source_id,
            )

        except AuditUnavailableError:
            raise AuditUnavailableError(
                "Mandatory audit unavailable"
            ) from None

        except PermissionError:
            self._record(
                principal_id,
                asset_id,
                AuditOutcome.DENIED,
            )

            raise PermissionError(
                "Breach access denied"
            ) from None

        except Exception:
            self._record(
                principal_id,
                asset_id,
                AuditOutcome.FAILURE,
            )

            raise BreachServiceError(
                "Breach operation failed"
            ) from None

        outcome = (
            AuditOutcome.SUCCESS
            if result.status in (
                ProviderStatus.MATCH_FOUND,
                ProviderStatus.NO_MATCH,
            )
            else AuditOutcome.FAILURE
        )

        self._record(
            principal_id,
            asset_id,
            outcome,
        )

        return result
