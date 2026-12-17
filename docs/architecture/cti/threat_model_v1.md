# SHERLOCK 2.0 - Threat Model

Version: 1.0-dev
Status: Proposed
Baseline: b3f4fb4

## 1. Methodology

Use STRIDE for threat identification.

- Spoofing
- Tampering
- Repudiation
- Information disclosure
- Denial of service
- Elevation of privilege

Severity ratings are preliminary design estimates,
not confirmed vulnerabilities.

## 2. Protected assets

- Bot authentication token
- External provider credentials
- Authorized asset inventory
- Subject and consent records
- Intelligence findings
- Relationship metadata
- Evidence integrity records
- Audit history
- Security reports
- Source approval registry

## 3. Threat actors

- Unauthorized bot users
- Malicious external content providers
- Compromised intelligence providers
- Malicious dependency maintainers
- Unauthorized internal operators
- Automated abuse clients

## 4. Trust boundaries

TB-001: Telegram client to bot.

TB-002: Bot to application service.

TB-003: Application to authorization engine.

TB-004: External provider to isolated connector.

TB-005: Connector to validation gateway.

TB-006: Validation gateway to intelligence engine.

TB-007: Application to storage.

TB-008: Application to audit subsystem.

TB-009: Report delivery to authorized recipient.

TB-010: Local account export to offline parser.

## 5. Threat inventory

TM-001: Malicious external content.
Severity: CRITICAL.
Controls: isolated processing, strict schemas,
no execution, bounded parsing.

TM-002: Unauthorized intelligence access.
Severity: CRITICAL.
Controls: deny-by-default, asset authorization,
scope checks, authorization recheck.

TM-003: Server-side request forgery.
Severity: HIGH.
Controls: approved destinations, fixed connectors,
network restrictions, redirect rejection.

TM-004: False breach claims.
Severity: HIGH.
Controls: provenance, independent corroboration,
confidence assessment, claim classification.

TM-005: Credential disclosure.
Severity: CRITICAL.
Controls: secret isolation, redaction,
restricted permissions, secret scanning.

TM-006: Unintended network egress.
Severity: HIGH.
Controls: isolated network policy,
approved routes, fail-closed behavior.

TM-007: Telegram identity spoofing.
Severity: HIGH.
Controls: authenticated requester context,
trusted ownership verification.

TM-008: Private metadata disclosure.
Severity: CRITICAL.
Controls: data minimization, consent,
pseudonymization, cross-user isolation.

TM-009: Resource exhaustion.
Severity: HIGH.
Controls: bounded inputs, quotas,
timeouts, concurrency limits.

TM-010: Evidence tampering.
Severity: HIGH.
Controls: SHA-256 integrity checks,
trusted provenance and audit checkpoints.

TM-011: SQL injection.
Severity: HIGH.
Controls: parameterized queries,
restricted database permissions.

TM-012: False relationship inference.
Severity: MEDIUM.
Controls: explicit relationship semantics,
source attribution and uncertainty labels.

TM-013: Malicious files and archives.
Severity: CRITICAL.
Controls: reject unsupported formats,
no automatic extraction or execution,
bounded offline processing.

TM-014: Audit bypass.
Severity: HIGH.
Controls: mandatory service-layer auditing,
fail-closed operations.

TM-015: Dependency supply chain compromise.
Severity: HIGH.
Controls: reviewed dependencies,
version pinning and vulnerability checks.

## 6. Data classification

PUBLIC:
Approved public threat advisories.

INTERNAL:
System configuration and operational metadata.

RESTRICTED:
Authorized asset identifiers,
consent records and relationship metadata.

SECRET:
Authentication tokens and provider credentials.

Raw stolen credentials and private third-party
communications are prohibited inputs.

## 7. Network security requirements

External connectors must be separated
from the main Telegram bot process.

No arbitrary user-controlled destinations.

No automatic fallback to direct networking.

No automatic redirects.

No automatic execution of retrieved content.

No unrestricted crawling.

External source approval is mandatory.

## 8. Telegram intelligence requirements

A Telegram ID is not proof of ownership.

Private relationship analysis requires
authorized account data.

Account exports remain local.

Message content is excluded from
stored intelligence findings and reports.

Observed public interaction is not proof
of private communication.

## 9. Security verification requirements

- Unauthorized asset access tests.
- Cross-user isolation tests.
- Invalid provider response tests.
- Resource exhaustion tests.
- Network destination policy tests.
- Redirect rejection tests.
- Sensitive data disclosure tests.
- Evidence integrity tests.
- Audit failure tests.
- Relationship semantics tests.
- Dependency integrity checks.
- Existing 979 regression tests.

## 10. Residual risks

External sources may be incomplete,
unavailable, compromised or inaccurate.

No-match results do not prove that
an asset has never been exposed.

Hash integrity does not establish
the truth of an external claim.

Tor connectivity does not guarantee
complete anonymity.

Existing phone subject repository
remains a WIP component.

Security controls described here
require implementation and verification.

## 11. Release gates

GATE-001: Architecture review completed.

GATE-002: Source approval policy implemented.

GATE-003: Authorization enforced.

GATE-004: Network isolation verified.

GATE-005: Sensitive data handling verified.

GATE-006: Audit integration verified.

GATE-007: Regression tests passing.

GATE-008: Dependency and secret scans reviewed.

No live provider integration before
the applicable security gates pass.
