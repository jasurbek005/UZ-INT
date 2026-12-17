"""Internal offline provider for synthetic exposure metadata."""

from datetime import datetime, timezone
from types import MappingProxyType

from core.intelligence.breach.models import (
    BreachEvent,
    BreachQueryResult,
    EvidenceStatus,
    ProviderStatus,
    require_identifier,
    require_utc,
)


class OfflineBreachProvider:
    """Read-only synthetic breach metadata provider.

    This component does not authenticate callers.
    Public access requires an authorized service.
    """

    MAX_DATASET_EVENTS = 1000

    def __init__(
        self,
        source_id: str,
        events: tuple[BreachEvent, ...],
        *,
        available: bool = True,
    ):
        require_identifier(source_id)

        if type(available) is not bool:
            raise ValueError("Invalid availability")

        if type(events) is not tuple:
            raise ValueError("Invalid dataset")

        if len(events) > self.MAX_DATASET_EVENTS:
            raise ValueError("Dataset capacity exceeded")

        index = {}
        seen = set()

        for event in events:
            if type(event) is not BreachEvent:
                raise ValueError("Invalid dataset event")

            if event.source_id != source_id:
                raise ValueError("Dataset source mismatch")

            if event.evidence_status is not EvidenceStatus.UNVERIFIED:
                raise ValueError(
                    "Synthetic evidence must remain unverified"
                )

            if event.event_id in seen:
                raise ValueError("Duplicate dataset event")

            seen.add(event.event_id)

            bucket = index.setdefault(
                event.asset_id, []
            )

            bucket.append(event)

            if len(bucket) > BreachQueryResult.MAX_EVENTS:
                raise ValueError("Asset capacity exceeded")

        self._source_id = source_id
        self._available = available

        self._index = MappingProxyType({
            asset_id: tuple(sorted(
                records,
                key=lambda event: (
                    event.observed_at,
                    event.event_id,
                ),
            ))
            for asset_id, records in index.items()
        })

    @property
    def source_id(self) -> str:
        return self._source_id

    def _now(self) -> datetime:
        return datetime.now(timezone.utc)

    def query(
        self,
        asset_id: str,
    ) -> BreachQueryResult:

        require_identifier(asset_id)

        checked_at = self._now()

        require_utc(checked_at)

        if not self._available:
            return BreachQueryResult(
                source_id=self._source_id,
                asset_id=asset_id,
                checked_at=checked_at,
                status=ProviderStatus.SOURCE_UNAVAILABLE,
            )

        events = self._index.get(asset_id, ())

        if any(
            event.collected_at > checked_at
            for event in events
        ):
            return BreachQueryResult(
                source_id=self._source_id,
                asset_id=asset_id,
                checked_at=checked_at,
                status=ProviderStatus.INVALID_RESPONSE,
            )

        return BreachQueryResult(
            source_id=self._source_id,
            asset_id=asset_id,
            checked_at=checked_at,
            status=(
                ProviderStatus.MATCH_FOUND
                if events
                else ProviderStatus.NO_MATCH
            ),
            events=events,
        )
