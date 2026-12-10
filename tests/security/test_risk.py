from dataclasses import replace

import pytest

from core.analysis.models import Finding, Severity
from core.inventory.models import Asset, AssetType, Criticality
from core.risk.engine import RiskEngine
from core.risk.models import RiskLevel


@pytest.fixture
def asset():
    return Asset(
        "lab-01",
        "Ubuntu Lab",
        AssetType.SERVER,
        "admin",
        Criticality.CRITICAL,
    )


@pytest.fixture
def finding():
    return Finding(
        "SEC-001",
        "lab-01",
        "evidence-01",
        "Configuration issue",
        Severity.HIGH,
        "Baseline policy violation",
        "Apply security hardening",
    )


@pytest.mark.parametrize("score,expected", [
    (0, RiskLevel.INFO),
    (1, RiskLevel.LOW),
    (3, RiskLevel.LOW),
    (4, RiskLevel.MEDIUM),
    (7, RiskLevel.MEDIUM),
    (8, RiskLevel.HIGH),
    (11, RiskLevel.HIGH),
    (12, RiskLevel.CRITICAL),
    (16, RiskLevel.CRITICAL),
])
def test_risk_classification(score, expected):
    assert RiskEngine.classify(score) == expected


@pytest.mark.parametrize("score", [
    -1, 17, None, "10", 1.5, True
])
def test_invalid_score(score):
    with pytest.raises(ValueError):
        RiskEngine.classify(score)


def test_assessment(asset, finding):
    result = RiskEngine().assess(finding, asset)

    assert result.score == 12
    assert result.level == RiskLevel.CRITICAL
    assert result.asset_id == asset.asset_id
    assert result.rule_id == finding.rule_id
    assert result.evidence_id == finding.evidence_id


def test_asset_mismatch(asset, finding):
    modified = replace(finding, asset_id="unknown")

    with pytest.raises(ValueError):
        RiskEngine().assess(modified, asset)


def test_invalid_finding(asset):
    with pytest.raises(ValueError):
        RiskEngine().assess(None, asset)


def test_invalid_asset(finding):
    with pytest.raises(ValueError):
        RiskEngine().assess(finding, None)


def test_invalid_severity(asset, finding):
    modified = replace(finding, severity="high")

    with pytest.raises(ValueError):
        RiskEngine().assess(modified, asset)


def test_info_risk(asset, finding):
    modified = replace(finding, severity=Severity.INFO)

    result = RiskEngine().assess(modified, asset)

    assert result.score == 0
    assert result.level == RiskLevel.INFO
