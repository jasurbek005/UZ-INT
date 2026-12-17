"""Security validation for offline breach metadata models."""

from dataclasses import (
    fields,
    replace,
    FrozenInstanceError,
)

from datetime import (
    datetime,
    timedelta,
    timezone,
)

import pytest

from core.intelligence.breach.models import (
    ExposureCategory,
    EvidenceStatus,
    ProviderStatus,
    ExposureSummary,
    BreachEvent,
    BreachQueryResult,
    MAX_REPORTED_COUNT,
)


NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)

SOURCE = "synthetic-lab"
ASSET = "lab-domain-001"


def make_event(**changes):
    values = {
        "event_id": "synthetic-event-001",
        "source_id": SOURCE,
        "asset_id": ASSET,
        "observed_at": NOW - timedelta(hours=1),
        "collected_at": NOW,
        "exposures": (
            ExposureSummary(
                ExposureCategory.EMAIL, 24
            ),
        ),
    }

    values.update(changes)

    return BreachEvent(**values)


def make_result(**changes):
    values = {
        "source_id": SOURCE,
        "asset_id": ASSET,
        "checked_at": NOW,
        "status": ProviderStatus.MATCH_FOUND,
        "events": (make_event(),),
    }

    values.update(changes)

    return BreachQueryResult(**values)


@pytest.mark.parametrize(
    "category", list(ExposureCategory)
)
def test_all_exposure_categories(category):
    summary = ExposureSummary(category, 1)

    assert summary.category is category


@pytest.mark.parametrize("category", [
    None,
    True,
    123,
    "email",
    "",
    object(),
])
def test_invalid_exposure_category(category):
    with pytest.raises(ValueError):
        ExposureSummary(category, 1)


@pytest.mark.parametrize("count", [
    None,
    1,
    24,
    MAX_REPORTED_COUNT,
])
def test_valid_reported_count(count):
    summary = ExposureSummary(
        ExposureCategory.EMAIL, count
    )

    assert summary.reported_count == count


@pytest.mark.parametrize("count", [
    True,
    False,
    0,
    -1,
    1.0,
    "24",
    MAX_REPORTED_COUNT + 1,
    10 ** 100,
    float("inf"),
    float("nan"),
])
def test_invalid_reported_count(count):
    with pytest.raises(ValueError):
        ExposureSummary(
            ExposureCategory.EMAIL, count
        )


@pytest.mark.parametrize("field", [
    "event_id",
    "source_id",
    "asset_id",
])
@pytest.mark.parametrize("value", [
    None,
    "",
    True,
    123,
    "invalid identifier",
    "invalid\nidentifier",
    "x" * 129,
    "a/b",
    "a\\b",
    "a\x00b",
])
def test_invalid_event_identifiers(field, value):
    with pytest.raises(ValueError):
        make_event(**{field: value})


@pytest.mark.parametrize("field", [
    "observed_at",
    "collected_at",
])
@pytest.mark.parametrize("value", [
    None,
    "2026-12-18",
    123,
    datetime(2026, 12, 18),
    datetime(
        2026, 12, 18,
        tzinfo=timezone(timedelta(hours=5)),
    ),
    NOW.replace(fold=1),
])
def test_invalid_event_timestamp(field, value):
    with pytest.raises(ValueError):
        make_event(**{field: value})


def test_invalid_event_chronology():
    with pytest.raises(ValueError):
        make_event(
            observed_at=NOW + timedelta(seconds=1)
        )


def test_equal_event_timestamps():
    event = make_event(observed_at=NOW)

    assert event.observed_at == event.collected_at


@pytest.mark.parametrize(
    "status", list(EvidenceStatus)
)
def test_evidence_status_model(status):
    event = make_event(evidence_status=status)

    assert event.evidence_status is status


@pytest.mark.parametrize("status", [
    None,
    True,
    123,
    "confirmed",
    object(),
])
def test_invalid_evidence_status(status):
    with pytest.raises(ValueError):
        make_event(evidence_status=status)


def test_default_evidence_status():
    assert (
        make_event().evidence_status
        is EvidenceStatus.UNVERIFIED
    )


@pytest.mark.parametrize("exposures", [
    None,
    [],
    (),
    "email",
    (None,),
    (object(),),
    ("email",),
])
def test_invalid_exposure_collection(exposures):
    with pytest.raises(ValueError):
        make_event(exposures=exposures)


def test_duplicate_exposure_category():
    with pytest.raises(ValueError):
        make_event(
            exposures=(
                ExposureSummary(
                    ExposureCategory.EMAIL, 1
                ),
                ExposureSummary(
                    ExposureCategory.EMAIL, 2
                ),
            )
        )


def test_maximum_exposure_categories():
    exposures = tuple(
        ExposureSummary(category)
        for category in ExposureCategory
    )

    event = make_event(exposures=exposures)

    assert len(event.exposures) == 10


def test_exposure_capacity_exceeded():
    exposures = (
        ExposureSummary(ExposureCategory.EMAIL),
    ) * 11

    with pytest.raises(ValueError):
        make_event(exposures=exposures)


@pytest.mark.parametrize(
    "status", list(ProviderStatus)
)
def test_provider_status_consistency(status):
    events = (
        (make_event(),)
        if status is ProviderStatus.MATCH_FOUND
        else ()
    )

    result = make_result(
        status=status,
        events=events,
    )

    assert result.status is status
    assert result.events == events


def test_match_found_requires_events():
    with pytest.raises(ValueError):
        make_result(events=())


@pytest.mark.parametrize("status", [
    ProviderStatus.NO_MATCH,
    ProviderStatus.SOURCE_UNAVAILABLE,
    ProviderStatus.ACCESS_DENIED,
    ProviderStatus.INVALID_RESPONSE,
])
def test_nonmatch_status_rejects_events(status):
    with pytest.raises(ValueError):
        make_result(status=status)


@pytest.mark.parametrize("status", [
    None,
    True,
    123,
    "match_found",
    object(),
])
def test_invalid_provider_status(status):
    with pytest.raises(ValueError):
        make_result(status=status)


@pytest.mark.parametrize("field", [
    "source_id",
    "asset_id",
])
@pytest.mark.parametrize("value", [
    None,
    "",
    True,
    123,
    "invalid\nidentifier",
    "x" * 129,
])
def test_invalid_result_identifiers(field, value):
    with pytest.raises(ValueError):
        make_result(**{field: value})


@pytest.mark.parametrize("value", [
    None,
    "2026-12-18",
    123,
    datetime(2026, 12, 18),
    NOW.replace(fold=1),
    datetime(
        2026, 12, 18,
        tzinfo=timezone(timedelta(hours=5)),
    ),
])
def test_invalid_query_timestamp(value):
    with pytest.raises(ValueError):
        make_result(checked_at=value)


def test_cross_source_event_rejected():
    event = make_event(
        source_id="different-source"
    )

    with pytest.raises(ValueError):
        make_result(events=(event,))


def test_cross_asset_event_rejected():
    event = make_event(
        asset_id="different-asset"
    )

    with pytest.raises(ValueError):
        make_result(events=(event,))


def test_collection_after_query_rejected():
    event = make_event(
        collected_at=NOW + timedelta(seconds=1)
    )

    with pytest.raises(ValueError):
        make_result(events=(event,))


def test_duplicate_event_identifier():
    first = make_event()

    second = make_event(
        evidence_status=EvidenceStatus.DISPUTED
    )

    with pytest.raises(ValueError):
        make_result(events=(first, second))


@pytest.mark.parametrize("events", [
    None,
    [],
    {},
    "event",
    (None,),
    (object(),),
    ("event",),
])
def test_invalid_event_collection(events):
    with pytest.raises(ValueError):
        make_result(events=events)


def test_maximum_event_capacity():
    events = tuple(
        make_event(
            event_id=f"synthetic-event-{index}"
        )
        for index in range(
            BreachQueryResult.MAX_EVENTS
        )
    )

    result = make_result(events=events)

    assert len(result.events) == 100


def test_event_capacity_exceeded():
    events = tuple(
        make_event(
            event_id=f"synthetic-event-{index}"
        )
        for index in range(
            BreachQueryResult.MAX_EVENTS + 1
        )
    )

    with pytest.raises(ValueError):
        make_result(events=events)


def test_exposure_summary_immutable():
    summary = ExposureSummary(
        ExposureCategory.EMAIL, 1
    )

    with pytest.raises(FrozenInstanceError):
        summary.reported_count = 100


def test_event_immutable():
    event = make_event()

    with pytest.raises(FrozenInstanceError):
        event.asset_id = "different-asset"


def test_query_result_immutable():
    result = make_result()

    with pytest.raises(FrozenInstanceError):
        result.events = ()


def test_replace_revalidates_event():
    event = make_event()

    with pytest.raises(ValueError):
        replace(event, exposures=())


def test_replace_revalidates_result():
    result = make_result()

    with pytest.raises(ValueError):
        replace(
            result,
            status=ProviderStatus.NO_MATCH,
        )


def test_exposure_metadata_fields():
    assert {
        field.name
        for field in fields(ExposureSummary)
    } == {
        "category",
        "reported_count",
    }


def test_event_metadata_fields():
    assert {
        field.name
        for field in fields(BreachEvent)
    } == {
        "event_id",
        "source_id",
        "asset_id",
        "observed_at",
        "collected_at",
        "exposures",
        "evidence_status",
    }


def test_query_metadata_fields():
    assert {
        field.name
        for field in fields(BreachQueryResult)
    } == {
        "source_id",
        "asset_id",
        "checked_at",
        "status",
        "events",
    }


def test_unknown_payload_field_rejected():
    with pytest.raises(TypeError):
        make_event(
            raw_payload=b"synthetic-placeholder"
        )


def test_no_match_distinct_from_unavailable():
    no_match = make_result(
        status=ProviderStatus.NO_MATCH,
        events=(),
    )

    unavailable = make_result(
        status=ProviderStatus.SOURCE_UNAVAILABLE,
        events=(),
    )

    assert no_match != unavailable
