"""Offline intelligence source registry."""

from types import MappingProxyType

from core.intelligence.sources.models import (
    IntelligenceSource,
    SourceCategory,
    SourceStatus,
    TransportType,
)

from security.policies.identifiers import valid_identifier


class SourceRegistry:
    """Read-only registry of trusted provisioning records."""

    MAX_SOURCES = 128

    def __init__(
        self,
        sources: tuple[IntelligenceSource, ...] = (),
    ):
        if type(sources) is not tuple:
            raise ValueError("Invalid source collection")

        if len(sources) > self.MAX_SOURCES:
            raise ValueError("Source capacity exceeded")

        records = {}

        for source in sources:
            if type(source) is not IntelligenceSource:
                raise ValueError("Invalid source record")

            if source.source_id in records:
                raise ValueError("Duplicate source identifier")

            records[source.source_id] = source

        self._records = MappingProxyType(records)

    def get_source(
        self,
        source_id: str,
    ) -> IntelligenceSource | None:

        if not valid_identifier(source_id):
            return None

        return self._records.get(source_id)

    def list_sources(self) -> tuple[IntelligenceSource, ...]:
        return tuple(
            self._records[key]
            for key in sorted(self._records)
        )

    def is_offline_eligible(self, source_id: str) -> bool:
        source = self.get_source(source_id)

        if source is None:
            return False

        return (
            source.status is SourceStatus.APPROVED
            and source.transport is TransportType.OFFLINE
            and source.category is SourceCategory.LABORATORY
        )

    def external_access_allowed(self, source_id: str) -> bool:
        # External activation is deliberately disabled.
        # A future authorization and audit boundary is required.
        return False

    def __len__(self) -> int:
        return len(self._records)
