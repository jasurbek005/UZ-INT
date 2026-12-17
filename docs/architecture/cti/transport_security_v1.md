# SHERLOCK CTI - Transport Security Contract

Version: 1.0-dev
Status: Proposed
Baseline: fa7cdd4

## Verified environment

- Tor version: 0.4.9.18
- Torsocks version: 2.5.0
- Official Tor connectivity check: PASS
- Offline sandbox probe: PASS
- Regression baseline: 994 tests
- Tor service stopped after verification

## Security requirements

TS-001: Deny external requests by default.

TS-002: Require an approved source registry.

TS-003: Require authorization for the assessed asset.

TS-004: Reject arbitrary user-supplied destinations.

TS-005: Reject unapproved redirects.

TS-006: Require TLS verification for HTTPS sources.

TS-007: Enforce connection and response timeouts.

TS-008: Enforce bounded response sizes.

TS-009: Enforce provider-specific rate limits.

TS-010: Prohibit direct fallback from Tor transport.

TS-011: Exclude credentials from logs and reports.

TS-012: Treat all external responses as untrusted.

TS-013: Prohibit execution of external content.

TS-014: Separate transport and offline parsing.

TS-015: Reject unsupported content types.

TS-016: Distinguish unavailable sources from no match.

TS-017: Preserve source provenance and timestamps.

TS-018: Require auditable authorization decisions.

TS-019: Restrict collection to authorized metadata.

TS-020: Prohibit ingestion of raw stolen credentials.

TS-021: Prohibit unauthorized personal-data collection.

TS-022: Prohibit automatic discovery of illicit sources.

TS-023: Require explicit provider approval.

TS-024: Reject invalid or oversized responses.

TS-025: Fail closed on authorization failure.

TS-026: Fail closed on mandatory audit failure.

TS-027: Require negative security tests.

TS-028: Require regression and dependency checks.

TS-029: Restrict transport credentials to their provider.

TS-030: Require review before live provider activation.

## Proposed initial resource limits

Connection timeout: 10 seconds
Read timeout: 20 seconds
Total request deadline: 45 seconds
Maximum response size: 262144 bytes
Maximum redirects: 0
Automatic retries: 0
Maximum concurrent requests per provider: 1

These are initial engineering defaults,
subject to provider-specific review.

## Initial permitted use cases

- Official Tor connectivity verification.
- Approved public security advisories.
- Authorized breach exposure metadata.
- Synthetic laboratory intelligence sources.
- Licensed threat intelligence APIs.

## Explicit exclusions

- Raw leaked databases.
- Stolen passwords and authentication tokens.
- Unauthorized identity-document collection.
- Private third-party communication metadata.
- Arbitrary onion crawling.
- Credential validation against third-party accounts.

## Current limitations

The official Tor connectivity test verifies
transport availability only.

The production transport connector has
not yet been implemented.

The offline source registry and audited authorization
adapter have been implemented and tested.
Production service enforcement and external provider
activation remain pending.

The offline sandbox remains a prototype.

Tor does not guarantee complete anonymity.

No external intelligence provider is
approved by this document alone.

## Acceptance gates

1. Source registry implementation.
2. Mandatory asset authorization.
3. Transport policy enforcement.
4. Bounded response validation.
5. Negative security tests.
6. Audit integration.
7. Dependency and secret review.
8. Explicit provider approval.
