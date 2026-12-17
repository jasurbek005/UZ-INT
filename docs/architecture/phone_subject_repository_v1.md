# SHERLOCK - Trusted Subject Repository

Version: 1.0
Phase: PH-03.4
Baseline: 649d6e8
Status: Proposed

## 1. Purpose

Provide a controlled repository for validated
PhoneSubject records.

The repository is an offline security prototype.
It does not authenticate users or establish
real-world phone ownership.

## 2. Implementation scope

- Python standard library sqlite3.
- SQLite in-memory database only.
- Synthetic identifiers and records only.
- No persistent personal data.
- No external provider integration.
- No Telegram integration.
- No new external dependencies.

## 3. Repository API

Proposed operations:

- create_pending(subject_id, owner_id)
- get(subject_id)
- mark_verified(subject_id)
- revoke(subject_id)
- close()

No generic update, save, replace or upsert API.

Missing subjects must not be created implicitly.

Verification timestamps must originate from
the repository clock, not caller input.

## 4. Data model

The repository must preserve the existing
PhoneSubject model contract.

Stored fields:

- subject_id
- owner_id
- verification_status
- verified_at

Status values:

- pending
- verified
- revoked

Subject and owner identifiers are immutable.

All records must be validated before insertion
and after reconstruction from database rows.

## 5. Lifecycle policy

Allowed transitions:

- pending -> verified
- pending -> revoked
- verified -> revoked

All other transitions are denied.

New records must start in pending state.

Pending records must not contain verified_at.

Verified records must contain a valid UTC
verification timestamp.

Revocation preserves the existing verification
timestamp, including None for pending subjects.

Revoked records cannot be reactivated.

Repeated transitions must not modify records.

## 6. Security requirements

SR-001: Subject identifiers must be unique.

SR-002: Strict model validation is mandatory.

SR-003: Duplicate creation must be rejected
without modifying the existing record.

SR-004: Subject and owner identifiers must
remain immutable.

SR-005: Verification transitions must follow
the explicit lifecycle policy.

SR-006: Revocation must be terminal.

SR-007: Database integrity constraints must
enforce structural invariants.

SR-008: Invalid input, corrupted records and
database failures must fail closed.

SR-009: Public errors must not expose identifiers,
SQL statements or private record contents.

SR-010: All 650 baseline tests must remain passing.

SR-011: SQL values must be parameterized.

SR-012: State-changing operations must be atomic.
Failed operations must not leave partial changes.

SR-013: Invalid stored records must be rejected
during reconstruction.

SR-014: Verification timestamps must use strict
UTC datetime validation and canonical encoding.

SR-015: Repository instances must use isolated
in-memory databases.

SR-016: Write operations require a trusted
application boundary. Real authentication and
ownership verification remain deferred.

SR-017: Missing subjects must not be created
implicitly by lookup or transition operations.

SR-018: External collection and persistent
personal data storage are prohibited in this phase.

## 7. Database policy

Use SQLite STRICT tables.

Use explicit NOT NULL, PRIMARY KEY and CHECK
constraints where applicable.

Use conditional state-changing statements to
prevent invalid lifecycle transitions.

Database errors must not produce successful
repository results.

The SQLite connection must remain internal
to the repository implementation.

## 8. Time policy

Use timezone-aware UTC datetime values.

Verification must use a validated repository
clock value.

Future verification timestamps must not be
accepted as valid verification records.

Timestamp serialization must preserve
microsecond precision.

## 9. Resource lifecycle

Each repository instance owns its connection.

Closing a repository must release its resources.

Operations after closure must fail safely.

No automatic reopening is permitted.

Concurrent and multi-process operation are
outside the initial prototype scope.

## 10. Trust boundary

The repository provides structural and lifecycle
integrity within its supported API.

It is not a security boundary against arbitrary
code execution inside the same Python process.

The mark_verified operation is an internal
prototype transition, not proof of ownership.

Production use requires authenticated identities,
trusted verification evidence and controlled
writer access.

CA-017 remains open.

## 11. Acceptance criteria

- All 650 baseline tests pass.
- All new repository security tests pass.
- Invalid lifecycle transitions are rejected.
- Duplicate and failed writes preserve state.
- Database corruption is rejected on read.
- No sensitive information appears in errors.
- Coverage gaps are explicitly documented.
- No real personal data is processed.

Acceptance is limited to the offline prototype.

Persistent storage requires a separate retention,
deletion and privacy policy review.
