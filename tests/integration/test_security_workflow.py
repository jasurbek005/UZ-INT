import json

from datetime import datetime, timedelta, timezone

import pytest

from core.authorization.engine import AuthorizationEngine
from core.authorization.models import (
    AuthorizationGrant,
    Permission,
)
from core.inventory.engine import AssetInventory
from core.inventory.models import (
    Asset,
    AssetType,
    Criticality,
)
from core.evidence.engine import EvidenceEngine
from core.evidence.models import EvidenceType
from core.analysis.engine import SecurityAnalysisEngine
from core.analysis.rules import RULES
from core.reporting.engine import ReportingEngine
from core.risk.models import RiskLevel


@pytest.fixture
def system():
    assets = (
        Asset(
            "lab-01",
            "Ubuntu Lab",
            AssetType.SERVER,
            "admin",
            Criticality.CRITICAL,
        ),
        Asset(
            "lab-02",
            "Windows Lab",
            AssetType.WORKSTATION,
            "admin",
            Criticality.MEDIUM,
        ),
    )

    expires = (
        datetime.now(timezone.utc)
        + timedelta(hours=1)
    )

    grants = (
        AuthorizationGrant(
            "analyst",
            "lab-01",
            frozenset(Permission),
            expires,
        ),
        AuthorizationGrant(
            "reader",
            "lab-01",
            frozenset({Permission.VIEW_ASSET}),
            expires,
        ),
    )

    auth = AuthorizationEngine(grants)
    inventory = AssetInventory(auth, assets)
    evidence = EvidenceEngine(auth, inventory)
    analysis = SecurityAnalysisEngine(evidence)
    reporting = ReportingEngine(
        auth, inventory, evidence
    )

    return inventory, evidence, analysis, reporting


def config_bytes(insecure=True):
    return json.dumps({
        rule.field: (
            rule.insecure_value
            if insecure
            else not rule.insecure_value
        )
        for rule in RULES
    }).encode()


def import_config(evidence, insecure=True):
    return evidence.import_evidence(
        "analyst",
        "lab-01",
        EvidenceType.CONFIGURATION,
        config_bytes(insecure),
    )


def test_complete_workflow(system):
    inventory, evidence, analysis, reporting = system

    assert len(inventory.list_assets("analyst")) == 1

    record = import_config(evidence)

    assert evidence.verify_integrity(record)

    findings = analysis.analyze_configuration(
        "analyst", record.evidence_id
    )

    assert len(findings) == 8

    report = reporting.generate(
        "analyst", record.evidence_id
    )

    assert report.total_findings == 8
    assert report.overall_risk == RiskLevel.CRITICAL

    payload = json.loads(
        reporting.to_json(report)
    )

    assert payload["asset_id"] == "lab-01"
    assert payload["evidence_id"] == record.evidence_id


def test_secure_workflow(system):
    _, evidence, _, reporting = system

    record = import_config(evidence, False)

    report = reporting.generate(
        "analyst", record.evidence_id
    )

    assert report.total_findings == 0
    assert report.overall_risk == RiskLevel.INFO


def test_asset_isolation(system):
    inventory, _, _, _ = system

    assert inventory.get_asset(
        "analyst", "lab-02"
    ) is None


def test_cross_asset_import_denied(system):
    _, evidence, _, _ = system

    with pytest.raises(PermissionError):
        evidence.import_evidence(
            "analyst",
            "lab-02",
            EvidenceType.CONFIGURATION,
            config_bytes(),
        )


def test_reader_cannot_import(system):
    _, evidence, _, _ = system

    with pytest.raises(PermissionError):
        evidence.import_evidence(
            "reader",
            "lab-01",
            EvidenceType.CONFIGURATION,
            config_bytes(),
        )


def test_reader_cannot_analyze(system):
    _, evidence, analysis, _ = system

    record = import_config(evidence)

    with pytest.raises(PermissionError):
        analysis.analyze_configuration(
            "reader", record.evidence_id
        )


def test_reader_cannot_generate_report(system):
    _, evidence, _, reporting = system

    record = import_config(evidence)

    with pytest.raises(PermissionError):
        reporting.generate(
            "reader", record.evidence_id
        )


def test_unknown_principal_denied(system):
    _, evidence, _, reporting = system

    record = import_config(evidence)

    with pytest.raises(PermissionError):
        reporting.generate(
            "unknown", record.evidence_id
        )


def test_invalid_configuration_denied(system):
    _, evidence, _, reporting = system

    record = evidence.import_evidence(
        "analyst",
        "lab-01",
        EvidenceType.CONFIGURATION,
        b'{"invalid": true}',
    )

    with pytest.raises(ValueError):
        reporting.generate(
            "analyst", record.evidence_id
        )


def test_report_contains_no_raw_evidence(system):
    _, evidence, _, reporting = system

    record = import_config(evidence)

    report = reporting.generate(
        "analyst", record.evidence_id
    )

    payload = json.loads(
        reporting.to_json(report)
    )

    assert "content" not in payload
    assert "content" not in json.dumps(payload)


def test_duplicate_configuration_keys_denied(system):
    _, evidence, _, reporting = system

    original = config_bytes().rstrip()

    field = RULES[0].field

    duplicate = (
        original[:-1]
        + b', '
        + json.dumps(field).encode()
        + b': false}'
    )

    record = evidence.import_evidence(
        "analyst",
        "lab-01",
        EvidenceType.CONFIGURATION,
        duplicate,
    )

    with pytest.raises(ValueError):
        reporting.generate(
            "analyst", record.evidence_id
        )
