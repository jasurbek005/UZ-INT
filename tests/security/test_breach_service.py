"""Security regression tests for authorized breach queries."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from core.authorization.engine import AuthorizationEngine
from core.authorization.models import (
    AuthorizationGrant,
    AuthorizationDecision,
    Permission,
)

from core.inventory.engine import AssetInventory
from core.inventory.models import (
    Asset,
    AssetType,
    Criticality,
)

from core.intelligence.sources.models import (
    IntelligenceSource,
    SourceCategory,
    SourceStatus,
    TransportType,
)

from core.intelligence.sources.registry import SourceRegistry

from core.intelligence.sources.authorization import (
    SourceAuthorizationEngine,
    SourceGrant,
    SourcePermission,
)

from core.intelligence.breach.fixtures import (
    SOURCE_ID,
    ASSET_A,
    ASSET_B,
    ASSET_EMPTY,
    build_demo_provider,
)

from core.intelligence.breach.models import (
    BreachQueryResult,
    EvidenceStatus,
    ProviderStatus,
)

from core.intelligence.breach.service import (
    AuthorizedBreachService,
    BreachServiceError,
)

from security.audit.engine import AuditEngine
from security.audit.integration import AuditUnavailableError
from security.audit.models import AuditAction, AuditOutcome


PRINCIPAL = "synthetic-analyst"

FULL_PERMISSIONS = frozenset({
    Permission.VIEW_ASSET,
    Permission.QUERY_BREACH,
})


def build_environment(
    *,
    permissions=FULL_PERMISSIONS,
    source_permissions=frozenset({
        SourcePermission.USE_OFFLINE_SOURCE,
    }),
    asset_expired=False,
    source_expired=False,
):
    now = datetime.now(timezone.utc)

    asset_expiry = (
        now - timedelta(seconds=1)
        if asset_expired
        else now + timedelta(hours=1)
    )

    grants = tuple(
        AuthorizationGrant(
            PRINCIPAL,
            asset_id,
            permissions,
            asset_expiry,
        )
        for asset_id in (ASSET_A, ASSET_EMPTY)
        if permissions
    )

    authorization = AuthorizationEngine(grants)

    inventory = AssetInventory(
        authorization,
        tuple(
            Asset(
                asset_id=asset_id,
                name=asset_id,
                asset_type=AssetType.APPLICATION,
                owner="synthetic-lab",
                criticality=Criticality.MEDIUM,
            )
            for asset_id in (
                ASSET_A,
                ASSET_B,
                ASSET_EMPTY,
            )
        ),
    )

    registry = SourceRegistry((
        IntelligenceSource(
            source_id=SOURCE_ID,
            display_name="Synthetic laboratory",
            category=SourceCategory.LABORATORY,
            transport=TransportType.OFFLINE,
            status=SourceStatus.APPROVED,
        ),
    ))

    created = now - timedelta(hours=2)

    source_expiry = (
        now - timedelta(seconds=1)
        if source_expired
        else now + timedelta(hours=1)
    )

    source_grants = (
        (
            SourceGrant(
                PRINCIPAL,
                SOURCE_ID,
                source_permissions,
                created,
                source_expiry,
            ),
        )
        if source_permissions
        else ()
    )

    source_authorization = SourceAuthorizationEngine(
        registry,
        source_grants,
    )

    provider = build_demo_provider()
    audit = AuditEngine()

    dependencies = {
        "authorization": authorization,
        "inventory": inventory,
        "registry": registry,
        "source_authorization": source_authorization,
        "provider": provider,
        "audit": audit,
    }

    service = AuthorizedBreachService(**dependencies)

    return service, dependencies


@pytest.fixture
def environment():
    return build_environment()


def query(service):
    return service.query(
        PRINCIPAL,
        ASSET_A,
        SOURCE_ID,
    )


def breach_records(audit):
    return tuple(
        record
        for record in audit.records()
        if record.action is AuditAction.BREACH_QUERY
    )


def test_authorized_match(environment):
    service, deps = environment

    result = query(service)

    assert result.status is ProviderStatus.MATCH_FOUND
    assert len(result.events) == 3

    assert all(
        event.asset_id == ASSET_A
        and event.source_id == SOURCE_ID
        and event.evidence_status is EvidenceStatus.UNVERIFIED
        for event in result.events
    )

    assert breach_records(deps["audit"])[-1].outcome \
        is AuditOutcome.SUCCESS


def test_authorized_no_match(environment):
    service, deps = environment

    result = service.query(
        PRINCIPAL,
        ASSET_EMPTY,
        SOURCE_ID,
    )

    assert result.status is ProviderStatus.NO_MATCH
    assert result.events == ()


@pytest.mark.parametrize("name", [
    "authorization",
    "inventory",
    "registry",
    "source_authorization",
    "provider",
    "audit",
])
@pytest.mark.parametrize("invalid", [
    None,
    object(),
    "invalid",
    123,
])
def test_invalid_dependencies(
    environment,
    name,
    invalid,
):
    _, deps = environment

    deps[name] = invalid

    with pytest.raises(ValueError):
        AuthorizedBreachService(**deps)


def test_inventory_dependency_mismatch(environment):
    _, deps = environment

    deps["authorization"] = AuthorizationEngine()

    with pytest.raises(ValueError):
        AuthorizedBreachService(**deps)


def test_registry_dependency_mismatch(environment):
    _, deps = environment

    deps["registry"] = SourceRegistry(
        deps["registry"].list_sources()
    )

    with pytest.raises(ValueError):
        AuthorizedBreachService(**deps)


@pytest.mark.parametrize("status", [
    SourceStatus.PROPOSED,
    SourceStatus.SUSPENDED,
    SourceStatus.REVOKED,
])
def test_unapproved_source(environment, status):
    _, deps = environment

    source = deps["registry"].get_source(SOURCE_ID)

    registry = SourceRegistry((
        replace(source, status=status),
    ))

    deps["registry"] = registry

    deps["source_authorization"] = (
        SourceAuthorizationEngine(registry)
    )

    with pytest.raises(ValueError):
        AuthorizedBreachService(**deps)


@pytest.mark.parametrize("permissions", [
    frozenset(),
    frozenset({Permission.VIEW_ASSET}),
    frozenset({Permission.QUERY_BREACH}),
    frozenset({Permission.GENERATE_REPORT}),
    frozenset({Permission.ANALYZE_EVIDENCE}),
])
def test_missing_asset_permissions(
    permissions,
    monkeypatch,
):
    service, deps = build_environment(
        permissions=permissions,
    )

    def forbidden_query(*args):
        pytest.fail("Unauthorized provider access")

    monkeypatch.setattr(
        deps["provider"],
        "query",
        forbidden_query,
    )

    with pytest.raises(PermissionError):
        query(service)

    assert breach_records(deps["audit"])[-1].outcome \
        is AuditOutcome.DENIED


@pytest.mark.parametrize("permissions", [
    frozenset(),
    frozenset({SourcePermission.VIEW_SOURCE}),
    frozenset({SourcePermission.APPROVE_SOURCE}),
    frozenset({SourcePermission.SUSPEND_SOURCE}),
    frozenset({SourcePermission.REVOKE_SOURCE}),
])
def test_missing_source_permission(
    permissions,
    monkeypatch,
):
    service, deps = build_environment(
        source_permissions=permissions,
    )

    def forbidden_query(*args):
        pytest.fail("Unauthorized provider access")

    monkeypatch.setattr(
        deps["provider"],
        "query",
        forbidden_query,
    )

    with pytest.raises(PermissionError):
        query(service)


@pytest.mark.parametrize("expired", [
    "asset",
    "source",
])
def test_expired_grants(expired):
    service, deps = build_environment(
        asset_expired=expired == "asset",
        source_expired=expired == "source",
    )

    with pytest.raises(PermissionError):
        query(service)

    assert breach_records(deps["audit"])[-1].outcome \
        is AuditOutcome.DENIED


@pytest.mark.parametrize(
    "principal,asset,source",
    [
        ("unknown-principal", ASSET_A, SOURCE_ID),
        (PRINCIPAL, ASSET_B, SOURCE_ID),
        (PRINCIPAL, "unknown-asset", SOURCE_ID),
        (PRINCIPAL, ASSET_A, "unknown-source"),
    ],
)
def test_scope_denial(
    environment,
    principal,
    asset,
    source,
):
    service, deps = environment

    with pytest.raises(PermissionError):
        service.query(principal, asset, source)

    assert breach_records(deps["audit"])[-1].outcome \
        is AuditOutcome.DENIED


@pytest.mark.parametrize("position", [0, 1, 2])
@pytest.mark.parametrize("invalid", [
    None,
    True,
    123,
    "",
    "invalid identifier",
    "a" * 129,
    "invalid\nidentifier",
    "../invalid",
    "https://example.invalid",
])
def test_invalid_identifiers(
    environment,
    position,
    invalid,
):
    service, deps = environment

    arguments = [
        PRINCIPAL,
        ASSET_A,
        SOURCE_ID,
    ]

    arguments[position] = invalid

    with pytest.raises(ValueError):
        service.query(*arguments)

    assert deps["audit"].records() == ()


@pytest.mark.parametrize("invalid", [
    None,
    True,
    {},
    [],
    "invalid",
    object(),
])
def test_invalid_provider_result(
    environment,
    monkeypatch,
    invalid,
):
    service, deps = environment

    monkeypatch.setattr(
        deps["provider"],
        "query",
        lambda asset: invalid,
    )

    with pytest.raises(BreachServiceError):
        query(service)

    assert breach_records(deps["audit"])[-1].outcome \
        is AuditOutcome.FAILURE


@pytest.mark.parametrize("field,value", [
    ("asset_id", ASSET_B),
    ("source_id", "other-source"),
    ("status", "match_found"),
    ("events", []),
    ("events", ()),
    ("checked_at", None),
])
def test_corrupted_result(
    environment,
    monkeypatch,
    field,
    value,
):
    service, deps = environment

    result = deps["provider"].query(ASSET_A)

    object.__setattr__(result, field, value)

    monkeypatch.setattr(
        deps["provider"],
        "query",
        lambda asset: result,
    )

    with pytest.raises(BreachServiceError):
        query(service)


@pytest.mark.parametrize("status", [
    EvidenceStatus.CONFIRMED,
    EvidenceStatus.CORROBORATED,
    EvidenceStatus.DISPUTED,
    EvidenceStatus.STALE,
])
def test_synthetic_evidence_escalation(
    environment,
    monkeypatch,
    status,
):
    service, deps = environment

    result = deps["provider"].query(ASSET_A)

    event = replace(
        result.events[0],
        evidence_status=status,
    )

    result = replace(
        result,
        events=(event,) + result.events[1:],
    )

    monkeypatch.setattr(
        deps["provider"],
        "query",
        lambda asset: result,
    )

    with pytest.raises(BreachServiceError):
        query(service)


@pytest.mark.parametrize("status", [
    ProviderStatus.SOURCE_UNAVAILABLE,
    ProviderStatus.INVALID_RESPONSE,
])
def test_provider_failure_status(
    environment,
    monkeypatch,
    status,
):
    service, deps = environment

    result = BreachQueryResult(
        source_id=SOURCE_ID,
        asset_id=ASSET_A,
        checked_at=datetime.now(timezone.utc),
        status=status,
    )

    monkeypatch.setattr(
        deps["provider"],
        "query",
        lambda asset: result,
    )

    returned = query(service)

    assert returned.status is status
    assert returned.events == ()

    assert breach_records(deps["audit"])[-1].outcome \
        is AuditOutcome.FAILURE


def test_provider_access_denied(
    environment,
    monkeypatch,
):
    service, deps = environment

    result = BreachQueryResult(
        source_id=SOURCE_ID,
        asset_id=ASSET_A,
        checked_at=datetime.now(timezone.utc),
        status=ProviderStatus.ACCESS_DENIED,
    )

    monkeypatch.setattr(
        deps["provider"],
        "query",
        lambda asset: result,
    )

    with pytest.raises(PermissionError):
        query(service)


def test_provider_exception_sanitized(
    environment,
    monkeypatch,
):
    service, deps = environment

    def failure(*args):
        raise RuntimeError(
            "synthetic-internal-detail"
        )

    monkeypatch.setattr(
        deps["provider"],
        "query",
        failure,
    )

    with pytest.raises(BreachServiceError) as exc:
        query(service)

    assert "synthetic-internal-detail" not in str(
        exc.value
    )

    assert breach_records(deps["audit"])[-1].outcome \
        is AuditOutcome.FAILURE


@pytest.mark.parametrize("invalid", [
    None,
    True,
    {},
    AuthorizationDecision(1, "invalid"),
    AuthorizationDecision("yes", "invalid"),
])
def test_invalid_authorization_decision(
    environment,
    monkeypatch,
    invalid,
):
    service, deps = environment

    monkeypatch.setattr(
        deps["authorization"],
        "authorize",
        lambda *args: invalid,
    )

    with pytest.raises(BreachServiceError):
        query(service)


def test_asset_authorization_recheck(
    environment,
    monkeypatch,
):
    service, deps = environment

    original = deps["provider"].query

    def revoke_after_query(asset):
        result = original(asset)

        monkeypatch.setattr(
            deps["authorization"],
            "authorize",
            lambda *args: AuthorizationDecision(
                False,
                "EXPIRED",
            ),
        )

        return result

    monkeypatch.setattr(
        deps["provider"],
        "query",
        revoke_after_query,
    )

    with pytest.raises(PermissionError):
        query(service)


def test_source_authorization_recheck(
    environment,
    monkeypatch,
):
    service, deps = environment

    original = deps["provider"].query

    def revoke_after_query(asset):
        result = original(asset)

        monkeypatch.setattr(
            deps["source_authorization"],
            "authorize",
            lambda *args: False,
        )

        return result

    monkeypatch.setattr(
        deps["provider"],
        "query",
        revoke_after_query,
    )

    with pytest.raises(PermissionError):
        query(service)


@pytest.mark.parametrize("action", [
    AuditAction.SOURCE_OFFLINE_USE,
    AuditAction.BREACH_QUERY,
])
def test_audit_failure_blocks_result(
    environment,
    monkeypatch,
    action,
):
    service, deps = environment

    original = deps["audit"].append

    def append(principal, resource, current, outcome):
        if current is action:
            raise RuntimeError("Synthetic failure")

        return original(
            principal,
            resource,
            current,
            outcome,
        )

    monkeypatch.setattr(
        deps["audit"],
        "append",
        append,
    )

    with pytest.raises(AuditUnavailableError):
        query(service)


def test_invalid_final_audit_record(
    environment,
    monkeypatch,
):
    service, deps = environment

    original = deps["audit"].append

    def append(principal, resource, action, outcome):
        if action is AuditAction.BREACH_QUERY:
            return None

        return original(
            principal,
            resource,
            action,
            outcome,
        )

    monkeypatch.setattr(
        deps["audit"],
        "append",
        append,
    )

    with pytest.raises(AuditUnavailableError):
        query(service)


def test_audit_capacity_exhaustion(
    environment,
    monkeypatch,
):
    service, deps = environment

    monkeypatch.setattr(
        deps["audit"],
        "MAX_RECORDS",
        2,
    )

    with pytest.raises(AuditUnavailableError):
        query(service)

    assert len(deps["audit"].records()) == 2


def test_post_effect_audit_failure(
    environment,
    monkeypatch,
):
    service, deps = environment

    original = deps["audit"].append

    def append(principal, resource, action, outcome):
        record = original(
            principal,
            resource,
            action,
            outcome,
        )

        if action is AuditAction.BREACH_QUERY:
            raise RuntimeError("Post-effect failure")

        return record

    monkeypatch.setattr(
        deps["audit"],
        "append",
        append,
    )

    with pytest.raises(AuditUnavailableError):
        query(service)

    assert AuditEngine.verify_chain(
        deps["audit"].records()
    )


def test_result_independent_copy(environment):
    service, deps = environment

    original = deps["provider"].query(ASSET_A)

    result = service._validate_result(
        original,
        ASSET_A,
        SOURCE_ID,
    )

    assert result == original
    assert result is not original

    for new, old in zip(
        result.events,
        original.events,
    ):
        assert new is not old

        for new_exposure, old_exposure in zip(
            new.exposures,
            old.exposures,
        ):
            assert new_exposure is not old_exposure


def test_concurrent_authorized_queries(environment):
    service, deps = environment

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = tuple(
            pool.map(
                lambda _: query(service),
                range(100),
            )
        )

    assert len(results) == 100

    assert all(
        result.status is ProviderStatus.MATCH_FOUND
        and len(result.events) == 3
        for result in results
    )

    records = deps["audit"].records()

    assert len(records) == 300

    assert len(breach_records(deps["audit"])) == 100

    assert AuditEngine.verify_chain(records)


def test_legacy_permission_values():
    assert Permission.VIEW_ASSET.value == "view_asset"
    assert Permission.IMPORT_EVIDENCE.value == "import_evidence"
    assert Permission.ANALYZE_EVIDENCE.value == "analyze_evidence"
    assert Permission.GENERATE_REPORT.value == "generate_report"
    assert Permission.QUERY_BREACH.value == "query_breach"


def test_breach_audit_action():
    assert AuditAction.BREACH_QUERY.value == "breach_query"
