import json

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from core.authorization.engine import AuthorizationEngine
from core.authorization.models import AuthorizationGrant, Permission
from core.inventory.engine import AssetInventory
from core.inventory.models import Asset, AssetType, Criticality
from core.evidence.engine import EvidenceEngine
from core.evidence.models import EvidenceType
from core.analysis.engine import SecurityAnalysisEngine
from core.analysis.rules import RULES

from security.audit.engine import AuditEngine
from security.audit.models import AuditAction, AuditOutcome
from security.audit.integration import AuditUnavailableError


@pytest.fixture
def system():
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
        frozenset(Permission),
        datetime.now(timezone.utc) + timedelta(hours=1),
    )

    auth = AuthorizationEngine((grant,))
    inventory = AssetInventory(auth, (asset,))
    evidence = EvidenceEngine(auth, inventory)
    audit = AuditEngine()

    analysis = SecurityAnalysisEngine(
        evidence,
        audit=audit,
    )

    return evidence, analysis, audit


def configuration(insecure=False):
    return json.dumps({
        rule.field: (
            rule.insecure_value
            if insecure
            else not rule.insecure_value
        )
        for rule in RULES
    }).encode()


def submit(evidence, content=None,
           evidence_type=EvidenceType.CONFIGURATION):

    if content is None:
        content = configuration()

    return evidence.import_evidence(
        "analyst",
        "lab-01",
        evidence_type,
        content,
    )


def test_secure_analysis(system):
    evidence, analysis, audit = system
    record = submit(evidence)

    assert analysis.analyze_configuration(
        "analyst", record.evidence_id
    ) == ()

    event, = audit.records()

    assert event.action is AuditAction.ANALYZE_EVIDENCE
    assert event.outcome is AuditOutcome.SUCCESS
    assert event.asset_id == "lab-01"


def test_insecure_analysis(system):
    evidence, analysis, audit = system
    record = submit(evidence, configuration(True))

    findings = analysis.analyze_configuration(
        "analyst", record.evidence_id
    )

    assert len(findings) == len(RULES)
    assert audit.records()[0].outcome is AuditOutcome.SUCCESS


def test_unauthorized_analysis(system):
    evidence, analysis, audit = system
    record = submit(evidence)

    with pytest.raises(PermissionError):
        analysis.analyze_configuration(
            "unknown", record.evidence_id
        )

    event, = audit.records()

    assert event.outcome is AuditOutcome.DENIED
    assert event.asset_id == analysis.UNRESOLVED_ASSET


@pytest.mark.parametrize("evidence_id", [
    "unknown",
    "",
    None,
    str(uuid4()),
])
def test_unknown_evidence(system, evidence_id):
    _, analysis, audit = system

    with pytest.raises(PermissionError):
        analysis.analyze_configuration(
            "analyst", evidence_id
        )

    event, = audit.records()

    assert event.outcome is AuditOutcome.DENIED
    assert event.asset_id == analysis.UNRESOLVED_ASSET


@pytest.mark.parametrize("content", [
    b"invalid-json",
    b"[]",
    b"null",
    b"{}",
    b'{"unknown": true}',
    b'{"duplicate": true, "duplicate": false}',
    b'{"number": NaN}',
])
def test_invalid_configuration(system, content):
    evidence, analysis, audit = system
    record = submit(evidence, content)

    with pytest.raises(ValueError):
        analysis.analyze_configuration(
            "analyst", record.evidence_id
        )

    event, = audit.records()

    assert event.outcome is AuditOutcome.FAILURE
    assert event.asset_id == "lab-01"


def test_invalid_boolean(system):
    evidence, analysis, audit = system

    config = json.loads(configuration())
    config[RULES[0].field] = 1

    record = submit(
        evidence,
        json.dumps(config).encode(),
    )

    with pytest.raises(ValueError):
        analysis.analyze_configuration(
            "analyst", record.evidence_id
        )

    assert audit.records()[0].outcome is AuditOutcome.FAILURE


def test_unsupported_evidence(system):
    evidence, analysis, audit = system

    record = submit(
        evidence,
        b"synthetic log",
        EvidenceType.SYSTEM_LOG,
    )

    with pytest.raises(ValueError):
        analysis.analyze_configuration(
            "analyst", record.evidence_id
        )

    assert audit.records()[0].outcome is AuditOutcome.FAILURE


def test_integrity_failure(system):
    evidence, analysis, audit = system
    record = submit(evidence)

    evidence._records[record.evidence_id] = replace(
        record,
        sha256="0" * 64,
    )

    with pytest.raises(ValueError):
        analysis.analyze_configuration(
            "analyst", record.evidence_id
        )

    event, = audit.records()

    assert event.outcome is AuditOutcome.FAILURE
    assert event.asset_id == analysis.UNRESOLVED_ASSET


@pytest.mark.parametrize("principal", [
    "",
    None,
    "invalid\nprincipal",
    "x" * 129,
])
def test_invalid_principal(system, principal):
    evidence, analysis, audit = system
    record = submit(evidence)

    with pytest.raises(ValueError):
        analysis.analyze_configuration(
            principal, record.evidence_id
        )

    assert audit.records() == ()


def test_invalid_audit_engine(system):
    evidence, _, _ = system

    with pytest.raises(ValueError):
        SecurityAnalysisEngine(
            evidence,
            audit=object(),
        )


def test_audit_capacity_failure(system, monkeypatch):
    evidence, analysis, audit = system
    record = submit(evidence, configuration(True))

    monkeypatch.setattr(audit, "MAX_RECORDS", 0)

    with pytest.raises(AuditUnavailableError):
        analysis.analyze_configuration(
            "analyst", record.evidence_id
        )

    assert audit.records() == ()


def test_audit_backend_failure(system, monkeypatch):
    evidence, analysis, audit = system
    record = submit(evidence)

    calls = []

    def fail(*args):
        calls.append(args)
        raise RuntimeError("Audit unavailable")

    monkeypatch.setattr(audit, "append", fail)

    with pytest.raises(AuditUnavailableError):
        analysis.analyze_configuration(
            "analyst", record.evidence_id
        )

    assert len(calls) == 1


def test_denial_audit_failure(system, monkeypatch):
    evidence, analysis, audit = system
    record = submit(evidence)

    monkeypatch.setattr(audit, "MAX_RECORDS", 0)

    with pytest.raises(AuditUnavailableError):
        analysis.analyze_configuration(
            "unknown", record.evidence_id
        )


def test_invalid_configuration_audit_failure(
    system, monkeypatch
):
    evidence, analysis, audit = system
    record = submit(evidence, b"invalid-json")

    monkeypatch.setattr(audit, "MAX_RECORDS", 0)

    with pytest.raises(AuditUnavailableError):
        analysis.analyze_configuration(
            "analyst", record.evidence_id
        )


def test_no_sensitive_content(system):
    evidence, analysis, audit = system

    record = submit(
        evidence,
        b"synthetic-confidential-payload",
    )

    with pytest.raises(ValueError):
        analysis.analyze_configuration(
            "analyst", record.evidence_id
        )

    payload = asdict(audit.records()[0])

    assert "content" not in payload
    assert "synthetic-confidential-payload" not in str(payload)
    assert record.evidence_id not in str(payload)


def test_concurrent_analysis(system):
    evidence, analysis, audit = system
    record = submit(evidence, configuration(True))

    def worker(_):
        return analysis.analyze_configuration(
            "analyst", record.evidence_id
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(50)))

    assert len(results) == 50
    assert all(len(r) == len(RULES) for r in results)
    assert len(audit.records()) == 50
    assert audit.verify_chain(audit.records())


def test_concurrent_audit_capacity(system, monkeypatch):
    evidence, analysis, audit = system
    record = submit(evidence, configuration(True))

    monkeypatch.setattr(audit, "MAX_RECORDS", 10)

    def worker(_):
        try:
            return analysis.analyze_configuration(
                "analyst", record.evidence_id
            )
        except AuditUnavailableError:
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(50)))

    accepted = [r for r in results if r is not None]

    assert len(accepted) == 10
    assert len(audit.records()) == 10
    assert audit.verify_chain(audit.records())


def test_mixed_outcomes(system):
    evidence, analysis, audit = system

    valid = submit(evidence)
    invalid = submit(evidence, b"invalid-json")

    analysis.analyze_configuration(
        "analyst", valid.evidence_id
    )

    with pytest.raises(PermissionError):
        analysis.analyze_configuration(
            "unknown", valid.evidence_id
        )

    with pytest.raises(ValueError):
        analysis.analyze_configuration(
            "analyst", invalid.evidence_id
        )

    assert tuple(
        event.outcome for event in audit.records()
    ) == (
        AuditOutcome.SUCCESS,
        AuditOutcome.DENIED,
        AuditOutcome.FAILURE,
    )

    assert audit.verify_chain(audit.records())


def test_legacy_constructor(system):
    evidence, _, audit = system
    record = submit(evidence)

    analysis = SecurityAnalysisEngine(evidence)

    assert analysis.analyze_configuration(
        "analyst", record.evidence_id
    ) == ()

    assert audit.records() == ()


def test_evidence_preserved_on_audit_failure(
    system, monkeypatch
):
    evidence, analysis, audit = system
    record = submit(evidence)

    monkeypatch.setattr(audit, "MAX_RECORDS", 0)

    with pytest.raises(AuditUnavailableError):
        analysis.analyze_configuration(
            "analyst", record.evidence_id
        )

    assert evidence.get_evidence(
        "analyst", record.evidence_id
    ) == record

    assert evidence.verify_integrity(record)
