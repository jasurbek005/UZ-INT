# Risk and Reporting Audit Contract

Version: 1.0
Status: Proposed
Baseline: 07f8704

## Scope

Authorized offline laboratory configuration analysis,
risk assessment and security reporting.

## Requirements

RRA-001:
RiskEngine remains a pure calculation component.

RRA-002:
ReportingEngine accepts a shared AuditEngine.

RRA-003:
Nested configuration analysis uses the same audit engine.

RRA-004:
Risk assessment produces one audit event per assessment batch,
including batches with zero findings.

RRA-005:
Report generation records SUCCESS, DENIED or FAILURE.

RRA-006:
Audit recording failure prevents report delivery.

RRA-007:
Findings must match the authorized asset and evidence.

RRA-008:
Report permissions must be rechecked before final delivery.

RRA-009:
Audit records must not contain raw evidence or findings.

RRA-010:
Unknown or unauthorized evidence must not disclose asset identity.

RRA-011:
Concurrent operations must preserve audit chain integrity.

RRA-012:
Existing constructors and report serialization remain compatible.

RRA-013:
Nested audit failures must not trigger recursive audit attempts.

RRA-014:
Partial audit histories must not be represented as completed reports.

## Successful operation

1. Resolve authorized evidence.
2. Verify report permission.
3. Resolve authorized asset.
4. Perform audited configuration analysis.
5. Validate finding associations.
6. Calculate risk assessments.
7. Record ASSESS_RISK success.
8. Construct report.
9. Recheck authorization.
10. Record GENERATE_REPORT success.
11. Return report.

## Failure policy

No report is returned when required audit recording fails.

Completed intermediate audit events remain recorded.

Audit SUCCESS describes completion of the recorded stage,
not guaranteed delivery to an external client.

## Known limitations

- In-memory audit storage.
- Optional auditing for legacy constructors.
- No durable transaction guarantees.
- No operation correlation identifier.
- Authorization rechecks are not atomic with delivery.
- Unresolved asset identifier is not yet reserved.

## Acceptance criteria

- All 320 baseline tests pass.
- New targeted audit tests pass.
- Unauthorized report requests are rejected.
- Audit failures prevent report delivery.
- Concurrent audit chains remain valid.
- No raw evidence is included in audit records.
