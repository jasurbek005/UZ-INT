import json

from datetime import datetime, timedelta, timezone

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


@pytest.fixture
def engines():
    asset = Asset(
        "lab-01",
        "Ubuntu Lab",
        AssetType.SERVER,
        "admin",
        Criticality.CRITICAL,
    )

    permissions = frozenset({
        Permission.VIEW_ASSET,
        Permission.IMPORT_EVIDENCE,
        Permission.ANALYZE_EVIDENCE,
        Permission.GENERATE_REPORT,
    })

    expires = datetime.now(timezone.utc) + timedelta(hours=1)

    grants = (
        AuthorizationGrant(
            "analyst",
            "lab-01",
            permissions,
            expires,
        ),
        AuthorizationGrant(
            "reader",
            "lab-01",
            frozenset({
                Permission.VIEW_ASSET,
                Permission.ANALYZE_EVIDENCE,
            }),
            expires,
        ),
    )

    auth = AuthorizationEngine(grants)
    inventory = AssetInventory(auth, (asset,))
    evidence = EvidenceEngine(auth, inventory)

    return evidence, ReportingEngine(
        auth, inventory, evidence
    )


def create_evidence(engine, insecure=True):
    config = {
        rule.field: (
            rule.insecure_value
            if insecure
            else not rule.insecure_value
        )
        for rule in RULES
    }

    return engine.import_evidence(
        "analyst",
        "lab-01",
        EvidenceType.CONFIGURATION,
        json.dumps(config).encode(),
    )


@pytest.fixture
def report(engines):
    evidence, reporting = engines
    record = create_evidence(evidence)

    return reporting.generate(
        "analyst", record.evidence_id
    )


def test_generate_report(report):
    assert report.total_findings == 8
    assert report.asset_id == "lab-01"


def test_overall_risk(report):
    assert report.overall_risk == RiskLevel.CRITICAL


def test_sorted_assessments(report):
    scores = [item.score for item in report.assessments]
    assert scores == sorted(scores, reverse=True)


def test_report_owner(report):
    assert report.generated_by == "analyst"


def test_report_timestamp(report):
    assert report.generated_at.utcoffset() is not None


def test_evidence_reference(report):
    assert all(
        item.evidence_id == report.evidence_id
        for item in report.assessments
    )


def test_secure_configuration(engines):
    evidence, reporting = engines
    record = create_evidence(evidence, insecure=False)

    result = reporting.generate(
        "analyst", record.evidence_id
    )

    assert result.total_findings == 0
    assert result.overall_risk == RiskLevel.INFO


def test_unauthorized_report(engines):
    evidence, reporting = engines
    record = create_evidence(evidence)

    with pytest.raises(PermissionError):
        reporting.generate("unknown", record.evidence_id)


def test_missing_report_permission(engines):
    evidence, reporting = engines
    record = create_evidence(evidence)

    with pytest.raises(PermissionError):
        reporting.generate("reader", record.evidence_id)


def test_unknown_evidence(engines):
    _, reporting = engines

    with pytest.raises(PermissionError):
        reporting.generate("analyst", "unknown")


def test_json_export(report):
    payload = json.loads(
        ReportingEngine.to_json(report)
    )

    assert payload["total_findings"] == 8
    assert payload["overall_risk"] == "critical"
    assert len(payload["assessments"]) == 8


def test_no_raw_evidence_export(report):
    payload = json.loads(
        ReportingEngine.to_json(report)
    )

    assert "content" not in payload


def test_invalid_report():
    with pytest.raises(ValueError):
        ReportingEngine.to_json(None)


def test_unique_report_id(engines):
    evidence, reporting = engines
    record = create_evidence(evidence)

    first = reporting.generate(
        "analyst", record.evidence_id
    )

    second = reporting.generate(
        "analyst", record.evidence_id
    )

    assert first.report_id != second.report_id
