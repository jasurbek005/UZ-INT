import json

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from core.authorization.engine import AuthorizationEngine
from core.authorization.models import AuthorizationGrant, Permission
from core.inventory.engine import AssetInventory
from core.inventory.models import Asset, AssetType, Criticality
from core.evidence.engine import EvidenceEngine
from core.evidence.models import EvidenceType
from core.analysis.rules import RULES
from core.reporting.engine import ReportingEngine
from core.risk.models import RiskLevel

from security.audit.engine import AuditEngine
from security.audit.models import AuditAction, AuditOutcome
from security.audit.integration import AuditUnavailableError


@pytest.fixture
def system():
    expires = datetime.now(timezone.utc) + timedelta(hours=1)

    asset = Asset(
        asset_id="lab-01",
        name="Ubuntu Lab",
        asset_type=AssetType.SERVER,
        owner="admin",
        criticality=Criticality.CRITICAL,
    )

    authorization = AuthorizationEngine((
        AuthorizationGrant(
            principal_id="analyst",
            asset_id="lab-01",
            permissions=frozenset(Permission),
            expires_at=expires,
        ),
        AuthorizationGrant(
            principal_id="reader",
            asset_id="lab-01",
            permissions=frozenset({
                Permission.VIEW_ASSET,
                Permission.ANALYZE_EVIDENCE,
            }),
            expires_at=expires,
        ),
    ))

    inventory = AssetInventory(
        authorization,
        (asset,),
    )

    evidence = EvidenceEngine(
        authorization,
        inventory,
    )

    audit = AuditEngine()

    reporting = ReportingEngine(
        authorization,
        inventory,
        evidence,
        audit=audit,
    )

    return authorization, inventory, evidence, audit, reporting


def create_evidence(evidence, insecure=True):
    payload = {
        rule.field: (
            rule.insecure_value
            if insecure
            else not rule.insecure_value
        )
        for rule in RULES
    }

    return evidence.import_evidence(
        "analyst",
        "lab-01",
        EvidenceType.CONFIGURATION,
        json.dumps(payload).encode(),
    )


def events(audit):
    return tuple(
        (record.action, record.outcome)
        for record in audit.records()
    )


SUCCESS_EVENTS = (
    (AuditAction.ANALYZE_EVIDENCE, AuditOutcome.SUCCESS),
    (AuditAction.ASSESS_RISK, AuditOutcome.SUCCESS),
    (AuditAction.GENERATE_REPORT, AuditOutcome.SUCCESS),
)


def test_successful_report(system):
    _, _, evidence, audit, reporting = system

    item = create_evidence(evidence)
    report = reporting.generate("analyst", item.evidence_id)

    assert report.total_findings == len(RULES)
    assert report.overall_risk == RiskLevel.CRITICAL
    assert events(audit) == SUCCESS_EVENTS
    assert audit.verify_chain(audit.records())


def test_secure_configuration(system):
    _, _, evidence, audit, reporting = system

    item = create_evidence(evidence, insecure=False)
    report = reporting.generate("analyst", item.evidence_id)

    assert report.total_findings == 0
    assert report.overall_risk == RiskLevel.INFO
    assert events(audit) == SUCCESS_EVENTS


@pytest.mark.parametrize("principal", [
    "unknown",
    "outsider",
    "unauthorized-user",
])
def test_unauthorized_principal(system, principal):
    _, _, evidence, audit, reporting = system

    item = create_evidence(evidence)

    with pytest.raises(PermissionError):
        reporting.generate(principal, item.evidence_id)

    assert events(audit) == (
        (AuditAction.GENERATE_REPORT, AuditOutcome.DENIED),
    )

    assert audit.records()[0].asset_id == (
        reporting.UNRESOLVED_ASSET
    )


@pytest.mark.parametrize("evidence_id", [
    "",
    "invalid-id",
    str(uuid4()),
])
def test_unknown_evidence(system, evidence_id):
    _, _, _, audit, reporting = system

    with pytest.raises(PermissionError):
        reporting.generate("analyst", evidence_id)

    assert events(audit) == (
        (AuditAction.GENERATE_REPORT, AuditOutcome.DENIED),
    )

    assert audit.records()[0].asset_id == (
        reporting.UNRESOLVED_ASSET
    )


def test_missing_report_permission(system):
    _, _, evidence, audit, reporting = system

    item = create_evidence(evidence)

    with pytest.raises(PermissionError):
        reporting.generate("reader", item.evidence_id)

    assert events(audit) == (
        (AuditAction.GENERATE_REPORT, AuditOutcome.DENIED),
    )


@pytest.mark.parametrize("principal", [
    "",
    "invalid principal",
    "../admin",
    None,
])
def test_invalid_principal(system, principal):
    _, _, evidence, audit, reporting = system

    item = create_evidence(evidence)

    with pytest.raises(ValueError):
        reporting.generate(principal, item.evidence_id)

    assert audit.records() == ()


@pytest.mark.parametrize("payload", [
    b"invalid-json",
    b"{}",
    b"[]",
    b'{"duplicate":true,"duplicate":false}',
])
def test_invalid_configuration(system, payload):
    _, _, evidence, audit, reporting = system

    item = evidence.import_evidence(
        "analyst",
        "lab-01",
        EvidenceType.CONFIGURATION,
        payload,
    )

    with pytest.raises(ValueError):
        reporting.generate("analyst", item.evidence_id)

    assert events(audit) == (
        (AuditAction.ANALYZE_EVIDENCE, AuditOutcome.FAILURE),
        (AuditAction.GENERATE_REPORT, AuditOutcome.FAILURE),
    )


@pytest.mark.parametrize("field,value", [
    ("asset_id", "lab-other"),
    ("evidence_id", str(uuid4())),
])
def test_finding_association(system, monkeypatch, field, value):
    _, _, evidence, audit, reporting = system

    item = create_evidence(evidence)
    original = reporting._analysis.analyze_configuration

    def modified_analysis(principal_id, evidence_id):
        findings = original(principal_id, evidence_id)

        return (
            replace(findings[0], **{field: value}),
            *findings[1:],
        )

    monkeypatch.setattr(
        reporting._analysis,
        "analyze_configuration",
        modified_analysis,
    )

    with pytest.raises(ValueError):
        reporting.generate("analyst", item.evidence_id)

    assert events(audit) == (
        (AuditAction.ANALYZE_EVIDENCE, AuditOutcome.SUCCESS),
        (AuditAction.ASSESS_RISK, AuditOutcome.FAILURE),
        (AuditAction.GENERATE_REPORT, AuditOutcome.FAILURE),
    )


def test_risk_engine_failure(system, monkeypatch):
    _, _, evidence, audit, reporting = system

    item = create_evidence(evidence)

    def fail(*args, **kwargs):
        raise RuntimeError("Synthetic risk failure")

    monkeypatch.setattr(reporting._risk, "assess", fail)

    with pytest.raises(RuntimeError):
        reporting.generate("analyst", item.evidence_id)

    assert events(audit) == (
        (AuditAction.ANALYZE_EVIDENCE, AuditOutcome.SUCCESS),
        (AuditAction.ASSESS_RISK, AuditOutcome.FAILURE),
        (AuditAction.GENERATE_REPORT, AuditOutcome.FAILURE),
    )


@pytest.mark.parametrize("capacity", [0, 1, 2])
def test_audit_capacity(system, monkeypatch, capacity):
    _, _, evidence, audit, reporting = system

    item = create_evidence(evidence)

    monkeypatch.setattr(AuditEngine, "MAX_RECORDS", capacity)

    with pytest.raises(AuditUnavailableError):
        reporting.generate("analyst", item.evidence_id)

    assert events(audit) == SUCCESS_EVENTS[:capacity]
    assert audit.verify_chain(audit.records())


def test_exact_audit_capacity(system, monkeypatch):
    _, _, evidence, audit, reporting = system

    item = create_evidence(evidence)

    monkeypatch.setattr(AuditEngine, "MAX_RECORDS", 3)

    report = reporting.generate("analyst", item.evidence_id)

    assert report.total_findings == len(RULES)
    assert events(audit) == SUCCESS_EVENTS


@pytest.mark.parametrize("failed_action", [
    AuditAction.ANALYZE_EVIDENCE,
    AuditAction.ASSESS_RISK,
    AuditAction.GENERATE_REPORT,
])
def test_audit_backend_failure(
    system,
    monkeypatch,
    failed_action,
):
    _, _, evidence, audit, reporting = system

    item = create_evidence(evidence)
    original = audit.append
    attempts = []

    def append(principal_id, asset_id, action, outcome):
        attempts.append(action)

        if action == failed_action:
            raise RuntimeError("Synthetic audit failure")

        return original(
            principal_id,
            asset_id,
            action,
            outcome,
        )

    monkeypatch.setattr(audit, "append", append)

    with pytest.raises(AuditUnavailableError):
        reporting.generate("analyst", item.evidence_id)

    expected = [
        AuditAction.ANALYZE_EVIDENCE,
        AuditAction.ASSESS_RISK,
        AuditAction.GENERATE_REPORT,
    ]

    index = expected.index(failed_action)

    assert attempts == expected[:index + 1]
    assert events(audit) == SUCCESS_EVENTS[:index]


def test_permission_expiration(system, monkeypatch):
    authorization, _, evidence, audit, reporting = system

    item = create_evidence(evidence)
    original = reporting._risk.assess

    def expire_during_risk(finding, asset):
        result = original(finding, asset)

        monkeypatch.setattr(
            authorization,
            "_now",
            lambda: datetime.now(timezone.utc)
            + timedelta(hours=2),
        )

        return result

    monkeypatch.setattr(
        reporting._risk,
        "assess",
        expire_during_risk,
    )

    with pytest.raises(PermissionError):
        reporting.generate("analyst", item.evidence_id)

    assert events(audit) == (
        (AuditAction.ANALYZE_EVIDENCE, AuditOutcome.SUCCESS),
        (AuditAction.ASSESS_RISK, AuditOutcome.SUCCESS),
        (AuditAction.GENERATE_REPORT, AuditOutcome.DENIED),
    )


def test_sensitive_content_not_logged(system):
    _, _, evidence, audit, reporting = system

    secret = "SYNTHETIC-SECRET-987654321"

    item = evidence.import_evidence(
        "analyst",
        "lab-01",
        EvidenceType.CONFIGURATION,
        json.dumps({"secret": secret}).encode(),
    )

    with pytest.raises(ValueError):
        reporting.generate("analyst", item.evidence_id)

    records = repr(audit.records())

    assert secret not in records
    assert item.evidence_id not in records


def test_concurrent_reports(system):
    _, _, evidence, audit, reporting = system

    item = create_evidence(evidence)

    def generate(_):
        return reporting.generate(
            "analyst",
            item.evidence_id,
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        reports = tuple(executor.map(generate, range(50)))

    assert len(reports) == 50
    assert len({r.report_id for r in reports}) == 50

    records = audit.records()

    assert len(records) == 150
    assert audit.verify_chain(records)

    for action, outcome in SUCCESS_EVENTS:
        assert events(audit).count((action, outcome)) == 50


def test_concurrent_capacity(system, monkeypatch):
    _, _, evidence, audit, reporting = system

    item = create_evidence(evidence)

    monkeypatch.setattr(AuditEngine, "MAX_RECORDS", 10)

    def generate(_):
        try:
            return reporting.generate(
                "analyst",
                item.evidence_id,
            )
        except AuditUnavailableError:
            return None

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = tuple(executor.map(generate, range(50)))

    successful = [result for result in results if result is not None]

    assert len(successful) <= 3
    assert len(audit.records()) == 10
    assert audit.verify_chain(audit.records())

    assert events(audit).count((
        AuditAction.GENERATE_REPORT,
        AuditOutcome.SUCCESS,
    )) == len(successful)


def test_legacy_constructor(system):
    authorization, inventory, evidence, _, _ = system

    reporting = ReportingEngine(
        authorization,
        inventory,
        evidence,
    )

    item = create_evidence(evidence)
    report = reporting.generate("analyst", item.evidence_id)

    assert report.total_findings == len(RULES)


def test_invalid_audit_engine(system):
    authorization, inventory, evidence, _, _ = system

    with pytest.raises(ValueError):
        ReportingEngine(
            authorization,
            inventory,
            evidence,
            audit=object(),
        )


def test_serialization_compatibility(system):
    _, _, evidence, audit, reporting = system

    item = create_evidence(evidence)
    report = reporting.generate("analyst", item.evidence_id)

    payload = json.loads(reporting.to_json(report))

    assert payload["asset_id"] == "lab-01"
    assert payload["evidence_id"] == item.evidence_id
    assert payload["total_findings"] == len(RULES)
    assert "content" not in payload
    assert events(audit) == SUCCESS_EVENTS


def test_evidence_preserved(system):
    _, _, evidence, audit, reporting = system

    item = create_evidence(evidence)

    reporting.generate("analyst", item.evidence_id)

    restored = evidence.get_evidence(
        "analyst",
        item.evidence_id,
    )

    assert restored == item
    assert evidence.verify_integrity(restored)
    assert audit.verify_chain(audit.records())
