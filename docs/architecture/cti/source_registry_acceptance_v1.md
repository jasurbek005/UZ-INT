# SHERLOCK CTI - Source Registry Acceptance

Version: 1.0-dev
Scope: Offline source registry and audited authorization
Baseline: d35cbe5
Status: Offline component acceptance

## 1. Implemented components

- Validated intelligence source models.
- Read-only source registry.
- Source lifecycle transition policy.
- Scoped source authorization grants.
- Maximum grant lifetime of 30 days.
- Duplicate grant rejection.
- Fail-closed clock error handling.
- Mandatory source audit adapter.
- Source-specific audit actions.
- Lifecycle-aware audited authorization.
- Concurrent audit append protection.

## 2. Verified regression baseline

Architecture baseline: 979 tests
Sandbox baseline: 994 tests
Source registry baseline: 1086 tests
Lifecycle baseline: 1150 tests
Authorization baseline: 1193 tests
Authorization hardening baseline: 1241 tests
Source audit baseline: 1330 tests

Source component tests: 336
New source audit tests: 89
Legacy audit tests: 131

## 3. Accepted offline scope

The source registry supports trusted provisioning,
read-only source metadata and scoped authorization.

The audited adapter records successful, denied
and failed policy decisions.

Audit recording failures prevent successful
authorization delivery.

Source lifecycle permissions are evaluated
through the lifecycle transition policy.

No lifecycle state mutation is performed.

No external intelligence provider is activated.

## 4. Remaining limitations

- Principal authentication is not implemented.
- Public service enforcement is not implemented.
- Source lifecycle mutations are not implemented.
- Grant revocation is not implemented.
- Audit storage remains in-memory.
- Audit capacity is finite.
- Rate limiting is not implemented.
- Durable audit transactions are absent.
- Independent trusted audit checkpoints are absent.
- Authorization decisions are not durable capabilities.
- Post-effect audit failures can leave audit records.
- The legacy asset_id field requires action-based
  resource type interpretation.
- The phone subject repository remains WIP.

## 5. Acceptance boundary

This acceptance applies only to the offline
source registry and audited authorization adapter.

It is not production security certification.

It does not approve live external providers,
network connectors or unauthorized data collection.

Future CTI operations must enforce authenticated
principal identity, authorized asset scope,
approved source policy and mandatory audit.

## 6. Next phase

CTI-04: Breach Intelligence Engine.

Initial implementation shall use synthetic
exposure metadata and approved offline fixtures.

No raw stolen credentials, leaked personal
documents or unauthorized personal data
shall be ingested.

External provider integration requires
separate security and authorization review.
