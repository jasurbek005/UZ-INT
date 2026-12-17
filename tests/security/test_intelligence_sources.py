"""Security tests for intelligence source models and registry."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError

import pytest

from core.intelligence.sources.models import (
    IntelligenceSource,
    SourceCategory,
    SourceStatus,
    TransportType,
)

from core.intelligence.sources.registry import SourceRegistry


def make_source(**changes):
    values = {
        "source_id": "lab-fixture",
        "display_name": "Synthetic Laboratory Source",
        "category": SourceCategory.LABORATORY,
        "transport": TransportType.OFFLINE,
        "status": SourceStatus.PROPOSED,
    }

    values.update(changes)

    return IntelligenceSource(**values)


def test_default_status():
    source = IntelligenceSource(
        source_id="lab-default",
        display_name="Laboratory Source",
        category=SourceCategory.LABORATORY,
        transport=TransportType.OFFLINE,
    )

    assert source.status is SourceStatus.PROPOSED


@pytest.mark.parametrize("value", [
    None,
    True,
    123,
    b"source",
    "",
    " ",
    "invalid source",
    "../source",
    "source/name",
    "source\n",
    "source\t",
    "manba-测试",
    "a" * 129,
])
def test_invalid_source_identifier(value):
    with pytest.raises(ValueError):
        make_source(source_id=value)


@pytest.mark.parametrize("value", [
    "a",
    "source-01",
    "source_01",
    "source.v1",
    "a" * 128,
])
def test_valid_source_identifier(value):
    assert make_source(source_id=value).source_id == value


@pytest.mark.parametrize("value", [
    None,
    True,
    123,
    b"name",
    "",
    " ",
    " Source",
    "Source ",
    "Source\nName",
    "Source\tName",
    "Source\x00Name",
    "Source\u202eName",
    "a" * 129,
])
def test_invalid_display_name(value):
    with pytest.raises(ValueError):
        make_source(display_name=value)


@pytest.mark.parametrize("field,value", [
    ("category", None),
    ("category", "laboratory"),
    ("category", True),
    ("transport", None),
    ("transport", "offline"),
    ("transport", 1),
    ("status", None),
    ("status", "approved"),
    ("status", True),
])
def test_invalid_enum_values(field, value):
    with pytest.raises(ValueError):
        make_source(**{field: value})


@pytest.mark.parametrize("field,value", [
    ("source_id", "changed"),
    ("display_name", "Changed"),
    ("category", SourceCategory.BREACH_METADATA),
    ("transport", TransportType.HTTPS),
    ("status", SourceStatus.APPROVED),
])
def test_source_immutability(field, value):
    source = make_source()

    with pytest.raises(FrozenInstanceError):
        setattr(source, field, value)


@pytest.mark.parametrize("transport", [
    TransportType.HTTPS,
    TransportType.TOR,
])
def test_laboratory_requires_offline(transport):
    with pytest.raises(ValueError):
        make_source(transport=transport)


@pytest.mark.parametrize("category", [
    category
    for category in SourceCategory
    if category is not SourceCategory.LABORATORY
])
def test_offline_requires_laboratory(category):
    with pytest.raises(ValueError):
        make_source(category=category)


@pytest.mark.parametrize("status", list(SourceStatus))
def test_offline_eligibility_by_status(status):
    source = make_source(status=status)
    registry = SourceRegistry((source,))

    assert registry.is_offline_eligible(
        source.source_id
    ) is (status is SourceStatus.APPROVED)


@pytest.mark.parametrize("status", list(SourceStatus))
@pytest.mark.parametrize("transport", [
    TransportType.HTTPS,
    TransportType.TOR,
])
def test_external_sources_always_blocked(status, transport):
    source = make_source(
        category=SourceCategory.BREACH_METADATA,
        transport=transport,
        status=status,
    )

    registry = SourceRegistry((source,))

    assert not registry.is_offline_eligible(
        source.source_id
    )

    assert not registry.external_access_allowed(
        source.source_id
    )


@pytest.mark.parametrize("value", [
    None,
    True,
    123,
    [],
    {},
    "invalid source",
    "unknown-source",
    "",
])
def test_unknown_or_invalid_lookup(value):
    registry = SourceRegistry((make_source(),))

    assert registry.get_source(value) is None
    assert not registry.is_offline_eligible(value)
    assert not registry.external_access_allowed(value)


@pytest.mark.parametrize("value", [
    None,
    [],
    {},
    "source",
    123,
])
def test_invalid_collection(value):
    with pytest.raises(ValueError):
        SourceRegistry(value)


@pytest.mark.parametrize("value", [
    None,
    object(),
    "source",
    {},
    123,
])
def test_invalid_source_record(value):
    with pytest.raises(ValueError):
        SourceRegistry((value,))


def test_duplicate_identifier():
    first = make_source()
    second = make_source(display_name="Another Source")

    with pytest.raises(ValueError):
        SourceRegistry((first, second))


def test_capacity_boundary():
    sources = tuple(
        make_source(source_id=f"lab-{index}")
        for index in range(SourceRegistry.MAX_SOURCES)
    )

    registry = SourceRegistry(sources)

    assert len(registry) == 128


def test_capacity_exceeded():
    sources = tuple(
        make_source(source_id=f"lab-{index}")
        for index in range(SourceRegistry.MAX_SOURCES + 1)
    )

    with pytest.raises(ValueError):
        SourceRegistry(sources)


def test_empty_registry():
    registry = SourceRegistry()

    assert len(registry) == 0
    assert registry.list_sources() == ()
    assert registry.get_source("unknown") is None
    assert not registry.is_offline_eligible("unknown")
    assert not registry.external_access_allowed("unknown")


def test_mapping_is_read_only():
    source = make_source()
    registry = SourceRegistry((source,))

    with pytest.raises(TypeError):
        registry._records["another"] = source


def test_deterministic_inventory():
    sources = tuple(
        make_source(source_id=value)
        for value in ("lab-z", "lab-a", "lab-m")
    )

    registry = SourceRegistry(sources)

    assert tuple(
        source.source_id
        for source in registry.list_sources()
    ) == ("lab-a", "lab-m", "lab-z")


def test_inventory_returns_tuple():
    registry = SourceRegistry((make_source(),))

    assert type(registry.list_sources()) is tuple


def test_source_resolution():
    source = make_source()
    registry = SourceRegistry((source,))

    assert registry.get_source(source.source_id) is source


def test_concurrent_reads():
    source = make_source(
        status=SourceStatus.APPROVED,
    )

    registry = SourceRegistry((source,))

    def read_source(_):
        return (
            registry.get_source(source.source_id),
            registry.is_offline_eligible(source.source_id),
            registry.external_access_allowed(source.source_id),
        )

    with ThreadPoolExecutor(max_workers=4) as executor:
        results = tuple(
            executor.map(read_source, range(100))
        )

    assert all(
        result == (source, True, False)
        for result in results
    )
