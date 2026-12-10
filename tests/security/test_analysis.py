import json
from datetime import datetime, timedelta, timezone

import pytest

from core.authorization.engine import AuthorizationEngine
from core.authorization.models import AuthorizationGrant, Permission
from core.inventory.engine import AssetInventory
from core.inventory.models import Asset, AssetType, Criticality
from core.evidence.engine import EvidenceEngine
from core.evidence.models import EvidenceType
from core.analysis.engine import SecurityAnalysisEngine
from core.analysis.rules import RULES


@pytest.fixture
def engines():
    asset = Asset(
        "lab-01",
        "Ubuntu Lab",
        AssetType.SERVER,
        "admin",
        Criticality.HIGH,
    )

    grant = AuthorizationGrant(
        "analyst",
        "lab-01",
        frozenset({
            Permission.VIEW_ASSET,
            Permission.IMPORT_EVIDENCE,
            Permission.ANALYZE_EVIDENCE,
        }),
        datetime.now(timezone.utc) + timedelta(hours=1),
    )

    auth = AuthorizationEngine((grant,))
    inventory = AssetInventory(auth, (asset,))
    evidence = EvidenceEngine(auth, inventory)

    return evidence, SecurityAnalysisEngine(evidence)


@pytest.fixture
def secure_config():
    return {
        rule.field: not rule.insecure_value
        for rule in RULES
    }


def import_config(engine, config):
    return engine.import_evidence(
        "analyst",
        "lab-01",
        EvidenceType.CONFIGURATION,
        json.dumps(config).encode(),
    )


def test_secure_configuration(engines, secure_config):
    evidence, analysis = engines
    record = import_config(evidence, secure_config)

    assert analysis.analyze_configuration(
        "analyst", record.evidence_id
    ) == ()


@pytest.mark.parametrize("rule", RULES)
def test_security_rules(engines, secure_config, rule):
    evidence, analysis = engines

    secure_config[rule.field] = rule.insecure_value
    record = import_config(evidence, secure_config)

    findings = analysis.analyze_configuration(
        "analyst", record.evidence_id
    )

    assert len(findings) == 1
    assert findings[0].rule_id == rule.rule_id
    assert findings[0].severity == rule.severity
    assert findings[0].asset_id == "lab-01"
    assert findings[0].evidence_id == record.evidence_id


def test_all_insecure(engines):
    evidence, analysis = engines

    config = {
        rule.field: rule.insecure_value
        for rule in RULES
    }

    record = import_config(evidence, config)

    assert len(analysis.analyze_configuration(
        "analyst", record.evidence_id
    )) == 8


def test_unauthorized_analysis(engines, secure_config):
    evidence, analysis = engines
    record = import_config(evidence, secure_config)

    with pytest.raises(PermissionError):
        analysis.analyze_configuration(
            "unknown", record.evidence_id
        )


def test_unknown_evidence(engines):
    _, analysis = engines

    with pytest.raises(PermissionError):
        analysis.analyze_configuration(
            "analyst", "unknown"
        )


@pytest.mark.parametrize("config", [
    [],
    None,
    {},
    {"unknown": True},
])
def test_invalid_configuration(engines, config):
    evidence, analysis = engines
    record = import_config(evidence, config)

    with pytest.raises(ValueError):
        analysis.analyze_configuration(
            "analyst", record.evidence_id
        )


def test_invalid_value(engines, secure_config):
    evidence, analysis = engines
    secure_config["ssh_root_login"] = "yes"
    record = import_config(evidence, secure_config)

    with pytest.raises(ValueError):
        analysis.analyze_configuration(
            "analyst", record.evidence_id
        )


def test_invalid_json(engines):
    evidence, analysis = engines

    record = evidence.import_evidence(
        "analyst",
        "lab-01",
        EvidenceType.CONFIGURATION,
        b"invalid-json",
    )

    with pytest.raises(ValueError):
        analysis.analyze_configuration(
            "analyst", record.evidence_id
        )


def test_unsupported_evidence(engines):
    evidence, analysis = engines

    record = evidence.import_evidence(
        "analyst",
        "lab-01",
        EvidenceType.SYSTEM_LOG,
        b"test log",
    )

    with pytest.raises(ValueError):
        analysis.analyze_configuration(
            "analyst", record.evidence_id
        )
