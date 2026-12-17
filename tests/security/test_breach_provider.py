"""Offline breach provider security regression."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from core.intelligence.breach.models import (
    BreachEvent,
    EvidenceStatus,
    ExposureCategory,
    ExposureSummary,
    ProviderStatus,
)

from core.intelligence.breach.provider import (
    OfflineBreachProvider,
)

from core.intelligence.breach.fixtures import (
    SOURCE_ID,
    ASSET_A,
    ASSET_B,
    ASSET_EMPTY,
    build_demo_provider,
)


NOW = datetime(
    2026, 12, 18,
    tzinfo=timezone.utc,
)


def make_event(**changes):
    values = {
        "event_id": "synthetic-event",
        "source_id": SOURCE_ID,
        "asset_id": ASSET_A,
        "observed_at": NOW - timedelta(days=1),
        "collected_at": NOW,
        "exposures": (
            ExposureSummary(
                ExposureCategory.EMAIL, 10
            ),
        ),
    }

    values.update(changes)

    return BreachEvent(**values)


@pytest.fixture
def provider(monkeypatch):
    instance = build_demo_provider()

    monkeypatch.setattr(
        instance, "_now", lambda: NOW
    )

    return instance


@pytest.mark.parametrize("asset_id,count", [
    (ASSET_A, 3),
    (ASSET_B, 1),
    (ASSET_EMPTY, 0),
])
def test_demo_queries(provider, asset_id, count):
    result = provider.query(asset_id)

    assert len(result.events) == count

    assert result.status is (
        ProviderStatus.MATCH_FOUND
        if count
        else ProviderStatus.NO_MATCH
    )

    assert all(
        event.asset_id == asset_id
        for event in result.events
    )


def test_source_identity(provider):
    assert provider.source_id == SOURCE_ID

    result = provider.query(ASSET_A)

    assert result.source_id == SOURCE_ID

    assert all(
        event.source_id == SOURCE_ID
        for event in result.events
    )


@pytest.mark.parametrize("value", [
    None, "", True, 123,
    "invalid source",
    "invalid\nsource",
    "x" * 129,
])
def test_invalid_source_identifier(value):
    with pytest.raises(ValueError):
        OfflineBreachProvider(value, ())


@pytest.mark.parametrize("value", [
    None, "", True, 123,
    "invalid asset",
    "invalid\nasset",
    "x" * 129,
])
def test_invalid_query_identifier(provider, value):
    with pytest.raises(ValueError):
        provider.query(value)


@pytest.mark.parametrize("value", [
    None, [], {}, "dataset",
    (None,), (object(),),
])
def test_invalid_dataset(value):
    with pytest.raises(ValueError):
        OfflineBreachProvider(SOURCE_ID, value)


@pytest.mark.parametrize("value", [
    None, 0, 1, "true", object(),
])
def test_invalid_availability(value):
    with pytest.raises(ValueError):
        OfflineBreachProvider(
            SOURCE_ID,
            (),
            available=value,
        )


def test_cross_source_rejection():
    event = make_event(
        source_id="different-source"
    )

    with pytest.raises(ValueError):
        OfflineBreachProvider(
            SOURCE_ID, (event,)
        )


def test_duplicate_event_rejection():
    event = make_event()

    with pytest.raises(ValueError):
        OfflineBreachProvider(
            SOURCE_ID, (event, event)
        )


def test_duplicate_across_assets():
    event = make_event()

    other = replace(
        event, asset_id=ASSET_B
    )

    with pytest.raises(ValueError):
        OfflineBreachProvider(
            SOURCE_ID, (event, other)
        )


@pytest.mark.parametrize("status", [
    EvidenceStatus.CONFIRMED,
    EvidenceStatus.CORROBORATED,
    EvidenceStatus.DISPUTED,
    EvidenceStatus.STALE,
])
def test_synthetic_evidence_status(status):
    event = make_event(
        evidence_status=status
    )

    with pytest.raises(ValueError):
        OfflineBreachProvider(
            SOURCE_ID, (event,)
        )


def test_unavailable_provider(monkeypatch):
    provider = OfflineBreachProvider(
        SOURCE_ID,
        (make_event(),),
        available=False,
    )

    monkeypatch.setattr(
        provider, "_now", lambda: NOW
    )

    result = provider.query(ASSET_A)

    assert result.status is (
        ProviderStatus.SOURCE_UNAVAILABLE
    )

    assert result.events == ()


def test_empty_dataset(monkeypatch):
    provider = OfflineBreachProvider(
        SOURCE_ID, ()
    )

    monkeypatch.setattr(
        provider, "_now", lambda: NOW
    )

    result = provider.query(ASSET_A)

    assert result.status is ProviderStatus.NO_MATCH
    assert result.events == ()


def test_future_collection_rejected(monkeypatch):
    event = make_event(
        collected_at=NOW + timedelta(seconds=1)
    )

    provider = OfflineBreachProvider(
        SOURCE_ID, (event,)
    )

    monkeypatch.setattr(
        provider, "_now", lambda: NOW
    )

    result = provider.query(ASSET_A)

    assert result.status is (
        ProviderStatus.INVALID_RESPONSE
    )

    assert result.events == ()


@pytest.mark.parametrize("value", [
    None,
    "invalid",
    datetime(2026, 12, 18),
    NOW.replace(fold=1),
])
def test_invalid_clock(provider, monkeypatch, value):
    monkeypatch.setattr(
        provider, "_now", lambda: value
    )

    with pytest.raises(ValueError):
        provider.query(ASSET_A)


def test_clock_exception(provider, monkeypatch):
    def fail():
        raise RuntimeError("Synthetic clock failure")

    monkeypatch.setattr(provider, "_now", fail)

    with pytest.raises(RuntimeError):
        provider.query(ASSET_A)


@pytest.mark.parametrize("count", [100, 101])
def test_asset_capacity(count):
    events = tuple(
        make_event(event_id=f"event-{index}")
        for index in range(count)
    )

    if count == 100:
        OfflineBreachProvider(SOURCE_ID, events)
    else:
        with pytest.raises(ValueError):
            OfflineBreachProvider(SOURCE_ID, events)


@pytest.mark.parametrize("count", [1000, 1001])
def test_dataset_capacity(count):
    events = tuple(
        make_event(
            event_id=f"event-{index}",
            asset_id=f"asset-{index}",
        )
        for index in range(count)
    )

    if count == 1000:
        OfflineBreachProvider(SOURCE_ID, events)
    else:
        with pytest.raises(ValueError):
            OfflineBreachProvider(SOURCE_ID, events)


def test_deterministic_order(monkeypatch):
    events = (
        make_event(event_id="event-c"),
        make_event(event_id="event-a"),
        make_event(event_id="event-b"),
    )

    provider = OfflineBreachProvider(
        SOURCE_ID, events
    )

    monkeypatch.setattr(
        provider, "_now", lambda: NOW
    )

    result = provider.query(ASSET_A)

    assert tuple(
        event.event_id
        for event in result.events
    ) == (
        "event-a",
        "event-b",
        "event-c",
    )


def test_read_only_index(provider):
    with pytest.raises(TypeError):
        provider._index[ASSET_A] = ()


def test_concurrent_asset_isolation(provider):
    assets = (
        ASSET_A, ASSET_B, ASSET_EMPTY
    ) * 40

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = tuple(
            pool.map(provider.query, assets)
        )

    assert len(results) == 120

    for asset, result in zip(assets, results):
        assert result.asset_id == asset

        assert all(
            event.asset_id == asset
            for event in result.events
        )


def test_repeated_query_consistency(provider):
    assert (
        provider.query(ASSET_A)
        == provider.query(ASSET_A)
    )


def test_query_performs_no_network(
    provider, monkeypatch,
):
    import socket

    def forbidden(*args, **kwargs):
        raise AssertionError(
            "Unexpected network access"
        )

    monkeypatch.setattr(
        socket, "socket", forbidden
    )

    monkeypatch.setattr(
        socket, "create_connection", forbidden
    )

    monkeypatch.setattr(
        socket, "getaddrinfo", forbidden
    )

    result = provider.query(ASSET_A)

    assert result.status is ProviderStatus.MATCH_FOUND
