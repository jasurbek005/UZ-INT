# SHERLOCK 2.0 - Cyber Threat Intelligence Platform

Version: 2.0-dev
Status: Proposed
Baseline: b3f4fb4
Regression baseline: 979 tests

## Objective

Build a defensive intelligence platform for
authorized assets, data exposure detection,
threat analysis and security reporting.

## Intelligence modules

1. Dark Web Threat Intelligence
2. Data Breach Intelligence
3. Telegram Intelligence
4. Social Graph Analysis
5. Indicator of Compromise Intelligence
6. Intelligence Source Registry
7. Secure Intelligence Ingestion
8. Data Exposure Classification
9. Intelligence Correlation
10. Continuous Threat Monitoring

## Existing security core

Preserve existing authorization, consent,
inventory, evidence, risk assessment,
audit and reporting modules.

The existing phone subject repository
remains a WIP component until reviewed.

## Data flow

Approved source
-> Source validation
-> Asset authorization
-> Secure ingestion
-> Data normalization
-> Classification
-> Deduplication
-> Correlation
-> Risk assessment
-> Evidence integrity
-> Audit
-> Authorized report

## Exposure categories

- Email address exposure
- Phone number exposure
- Credential exposure
- Password hash exposure
- API credential exposure
- Identity document exposure
- Financial data exposure
- Corporate document exposure
- Database exposure
- Ransomware incident claims

Categories describe reported exposure.
Raw sensitive values are not required.

## Evidence states

- UNVERIFIED
- CORROBORATED
- CONFIRMED
- DISPUTED
- STALE

## Provider result states

- MATCH_FOUND
- NO_MATCH
- SOURCE_UNAVAILABLE
- ACCESS_DENIED
- INVALID_RESPONSE

NO_MATCH does not prove absence of exposure.

## Source policy

Use documented and approved sources.

Do not retrieve stolen credential databases,
private communications or sensitive documents.

Do not bypass access controls.

Do not interact with criminal marketplaces.

Do not expose raw credentials in reports.

## Deployment

Initial implementation is offline.

Use synthetic fixtures for security tests.

External integrations require individual
source review and explicit approval.

PostgreSQL and Redis are deferred.

## Acceptance criteria

- Preserve 979 regression tests.
- Enforce asset authorization.
- Reject unapproved intelligence sources.
- Distinguish claims from verified findings.
- Preserve source provenance.
- Prevent sensitive data disclosure.
- Enforce resource and retention limits.
