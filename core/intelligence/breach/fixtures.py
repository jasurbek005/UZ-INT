"""Artificial laboratory fixtures; no real breach records."""

from datetime import datetime, timedelta, timezone

from core.intelligence.breach.models import (
    BreachEvent,
    ExposureCategory,
    ExposureSummary,
)

from core.intelligence.breach.provider import (
    OfflineBreachProvider,
)


SOURCE_ID = "synthetic-breach-lab"

ASSET_A = "lab-domain-001"
ASSET_B = "lab-domain-002"
ASSET_EMPTY = "lab-domain-003"


def build_demo_provider() -> OfflineBreachProvider:
    collected = datetime(
        2026, 12, 1,
        tzinfo=timezone.utc,
    )

    events = (
        BreachEvent(
            event_id="synthetic-event-001",
            source_id=SOURCE_ID,
            asset_id=ASSET_A,
            observed_at=collected - timedelta(days=10),
            collected_at=collected,
            exposures=(
                ExposureSummary(
                    ExposureCategory.EMAIL, 24
                ),
                ExposureSummary(
                    ExposureCategory.PASSWORD_HASH, 8
                ),
            ),
        ),
        BreachEvent(
            event_id="synthetic-event-002",
            source_id=SOURCE_ID,
            asset_id=ASSET_A,
            observed_at=collected - timedelta(days=5),
            collected_at=collected,
            exposures=(
                ExposureSummary(
                    ExposureCategory.PHONE, 12
                ),
                ExposureSummary(
                    ExposureCategory.API_CREDENTIAL, 2
                ),
            ),
        ),
        BreachEvent(
            event_id="synthetic-event-003",
            source_id=SOURCE_ID,
            asset_id=ASSET_A,
            observed_at=collected - timedelta(days=1),
            collected_at=collected,
            exposures=(
                ExposureSummary(
                    ExposureCategory.CORPORATE_DOCUMENT,
                    3,
                ),
            ),
        ),
        BreachEvent(
            event_id="synthetic-event-004",
            source_id=SOURCE_ID,
            asset_id=ASSET_B,
            observed_at=collected,
            collected_at=collected,
            exposures=(
                ExposureSummary(
                    ExposureCategory.DATABASE
                ),
            ),
        ),
    )

    return OfflineBreachProvider(
        SOURCE_ID,
        events,
    )
