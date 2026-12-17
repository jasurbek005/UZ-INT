# SHERLOCK CTI - Source Audit Contract

Version: 1.0-dev
Status: Proposed
Baseline: d35cbe5
Regression baseline: 1241 tests

## 1. Objective

Provide mandatory, fail-closed audit integration
for offline intelligence source authorization.

Preserve existing Security Engine behavior and
existing audit hash-chain compatibility.

## 2. Architecture

SourceAuthorizationEngine remains a pure
authorization policy component.

SourceAuditIntegration becomes the audited
authorization boundary for the future CTI service.

The existing AuditEngine supplies sequence,
timestamp, locking and hash-chain integrity.

No external transport is activated.

## 3. Security requirements

SAI-001: Require an explicit AuditEngine instance.

SAI-002: Reject missing or invalid dependencies.

SAI-003: Audit valid source authorization requests.

SAI-004: Audit source approval decisions.

SAI-005: Audit source suspension decisions.

SAI-006: Audit source revocation decisions.

SAI-007: Audit offline source use decisions.

SAI-008: Record denied authorization decisions.

SAI-009: Record unexpected policy failures.

SAI-010: Fail closed when audit recording fails.

SAI-011: Never recursively audit an audit failure.

SAI-012: Preserve existing audit record hashes.

SAI-013: Preserve existing audit action values.

SAI-014: Validate identifiers before audit processing.

SAI-015: Never record raw credentials or payloads.

SAI-016: Use internal opaque principal identifiers.

SAI-017: Distinguish source events from asset events.

SAI-018: Preserve thread-safe audit appends.

SAI-019: Preserve terminal revoked source policy.

SAI-020: Keep all external access disabled.

SAI-021: Do not interpret authorization success
as a completed lifecycle mutation.

SAI-022: Reject malformed permissions and targets.

SAI-023: Do not expose internal exception details
through future public service responses.

SAI-024: Preserve all existing regression tests.

SAI-025: Require synthetic security test fixtures.

SAI-026: Require source-specific audit actions.

SAI-027: Do not allow unaudited policy decisions
to authorize future public service operations.

SAI-028: Document audit capacity and availability
limitations.

SAI-029: Recheck authorization before future
state-changing operations.

SAI-030: Require explicit acceptance before
external provider activation.

## 4. Proposed audit actions

SOURCE_VIEW
SOURCE_APPROVAL
SOURCE_SUSPENSION
SOURCE_REVOCATION
SOURCE_OFFLINE_USE
SOURCE_AUTHORIZATION

Existing action names and values remain unchanged.

## 5. Resource identity semantics

The existing AuditRecord asset_id field is a
legacy resource identifier field.

For source-specific actions only, its value
represents the internal source identifier.

Consumers must interpret the resource type
from the audit action.

Source and asset events must not be correlated
using the identifier alone.

The logical resource key is:

    (resource_type, resource_identifier)

No source identifier truncation is permitted.

No audit record schema migration is introduced
during this offline integration phase.

## 6. Outcome semantics

SUCCESS:
    Authorization policy returned True.

DENIED:
    Authorization policy returned False.

FAILURE:
    An unexpected policy execution error occurred.

SUCCESS does not indicate provider activation,
network access or completed lifecycle mutation.

Malformed requests are rejected before policy
execution. Invalid identifiers are not copied
into audit records.

## 7. Failure semantics

If audit append raises an exception:

- Do not return a successful authorization.
- Raise AuditUnavailableError.
- Do not retry automatically.
- Do not recursively append another audit event.

If policy execution raises an exception:

- Attempt one FAILURE audit record.
- Propagate an appropriate internal error.
- Never return an allowed decision.

Clock failures currently return False from
the authorization policy and are recorded
as DENIED unless policy semantics are extended.

## 8. Trust boundary

The authorization engine and source registry
remain trusted internal components.

Direct policy access is not a public service API.

The audited adapter does not authenticate users.

Future service integration must derive principal
identifiers from authenticated sessions.

Caller-supplied Telegram IDs, phone numbers and
email addresses must not become audit principals.

## 9. Concurrency

The existing AuditEngine lock serializes appends.

Authorization decisions remain read-only.

The adapter does not introduce mutable
source lifecycle state.

A successful policy check is not a durable
authorization capability.

Future lifecycle mutation requires an explicit
transaction and authorization recheck.

## 10. Known limitations

- Audit storage is in-memory.
- Audit capacity is finite.
- Rate limiting is not yet implemented.
- Durable transactions are not implemented.
- Grant revocation is not implemented.
- Principal authentication is not implemented.
- Independent trusted audit checkpoints are absent.
- Hash chains cannot independently detect
  complete history replacement or tail truncation.
- Post-effect audit exceptions may leave a record
  even when the caller receives an error.
- The adapter does not repair legacy audit flaws.
- No external provider is activated.

## 11. Acceptance gates

1. Source-specific audit actions implemented.
2. Mandatory audit dependency validated.
3. Allowed and denied decisions audited.
4. Policy failures audited.
5. Audit failure blocks successful delivery.
6. No recursive audit behavior.
7. Concurrent audit integrity verified.
8. Source and asset event semantics distinguished.
9. External access remains disabled.
10. Existing regression tests preserved.
11. Dependency and secret scans reviewed.
12. Local Git checkpoint created.
