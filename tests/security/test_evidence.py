from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib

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


@pytest.fixture
def engine():
    asset = Asset(
        "lab-01",
        "Ubuntu Lab",
        AssetType.SERVER,
        "lab-admin",
        Criticality.HIGH,
    )

    grant = AuthorizationGrant(
        "analyst-01",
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

    return EvidenceEngine(auth, inventory)


@pytest.fixture
def evidence(engine):
    return engine.import_evidence(
        "analyst-01",
        "lab-01",
        EvidenceType.SECURITY_REPORT,
        b"Laboratory security report",
    )


def test_import(evidence):
    assert evidence.asset_id == "lab-01"


def test_hash(evidence):
    assert evidence.sha256 == hashlib.sha256(
        evidence.content
    ).hexdigest()


def test_integrity(engine, evidence):
    assert engine.verify_integrity(evidence)


def test_modified_content(engine, evidence):
    modified = replace(
        evidence,
        content=b"Modified content",
    )
    assert not engine.verify_integrity(modified)


def test_modified_hash(engine, evidence):
    modified = replace(evidence, sha256="0" * 64)
    assert not engine.verify_integrity(modified)


def test_modified_size(engine, evidence):
    modified = replace(evidence, size_bytes=999)
    assert not engine.verify_integrity(modified)


def test_authorized_read(engine, evidence):
    assert engine.get_evidence(
        "analyst-01", evidence.evidence_id
    ) == evidence


def test_unauthorized_read(engine, evidence):
    assert engine.get_evidence(
        "unknown", evidence.evidence_id
    ) is None


def test_unknown_evidence(engine):
    assert engine.get_evidence(
        "analyst-01", "unknown"
    ) is None


def test_unauthorized_import(engine):
    with pytest.raises(PermissionError):
        engine.import_evidence(
            "unknown",
            "lab-01",
            EvidenceType.SECURITY_REPORT,
            b"test",
        )


def test_unknown_asset(engine):
    with pytest.raises(PermissionError):
        engine.import_evidence(
            "analyst-01",
            "unknown",
            EvidenceType.SECURITY_REPORT,
            b"test",
        )


@pytest.mark.parametrize("content", [
    b"",
    "invalid",
    None,
    123,
])
def test_invalid_content(engine, content):
    with pytest.raises(ValueError):
        engine.import_evidence(
            "analyst-01",
            "lab-01",
            EvidenceType.SECURITY_REPORT,
            content,
        )


def test_size_limit(engine):
    with pytest.raises(ValueError):
        engine.import_evidence(
            "analyst-01",
            "lab-01",
            EvidenceType.SECURITY_REPORT,
            b"x" * (engine.MAX_EVIDENCE_SIZE + 1),
        )


def test_invalid_type(engine):
    with pytest.raises(ValueError):
        engine.import_evidence(
            "analyst-01",
            "lab-01",
            "invalid",
            b"test",
        )


def test_unique_id(engine, evidence):
    second = engine.import_evidence(
        "analyst-01",
        "lab-01",
        EvidenceType.SECURITY_REPORT,
        evidence.content,
    )
    assert second.evidence_id != evidence.evidence_id


def test_capacity_limit(engine, evidence, monkeypatch):
    monkeypatch.setattr(engine, "MAX_RECORDS", 1)

    with pytest.raises(ValueError):
        engine.import_evidence(
            "analyst-01",
            "lab-01",
            EvidenceType.SECURITY_REPORT,
            b"Another report",
        )
