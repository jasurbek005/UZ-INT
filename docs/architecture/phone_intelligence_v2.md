# SHERLOCK - Phone Intelligence v2

Version: 2.0-dev
Status: Proposed
Baseline: d8455e3

## Objective

Extend existing phone metadata analysis with
consent-based contact tags and verified reputation data.

## Components

- Phone metadata analyzer
- Phone subject verification
- Consent engine
- Contact tags engine
- Reputation engine
- Authorized provider interface
- SQLite repository
- Phone intelligence service
- Telegram integration

## Security requirements

PH-S001: Preserve existing phone metadata behavior.

PH-S002: Normalize phone numbers to E.164 format.

PH-S003: Require verified ownership and explicit
consent before returning private contact tags.

PH-S004: Deny access by default.

PH-S005: Enforce consent scope and expiration.

PH-S006: Support consent revocation.

PH-S007: Do not collect third-party address books.

PH-S008: Do not disclose contributor identities.

PH-S009: Use parameterized SQL queries.

PH-S010: Do not log raw phone numbers or secrets.

PH-S011: Enforce bounded input and resource limits.

PH-S012: Identify data sources and freshness.

PH-S013: Do not fabricate contact tags or reputation.

PH-S014: Distinguish unavailable data from empty results.

PH-S015: Reject unauthorized external providers.

PH-S016: Protect against cross-user data disclosure.

PH-S017: Use synthetic data in automated tests.

PH-S018: Support deletion of personal records.

PH-S019: Preserve all existing regression tests.

PH-S020: Do not classify a person as a fraudster
based on unverified user submissions.

## Storage

Use SQLite for the initial local prototype.

Use opaque subject identifiers.
Define retention and deletion policies before
enabling persistent personal data storage.

## Provider policy

External providers require documented authorization,
privacy review and an approved API contract.

No unauthorized scraping or leaked databases.

## Initial implementation

Offline prototype with synthetic records.

No external contact lookup until an approved
provider and ownership verification are available.

## Acceptance criteria

- Existing 355 tests remain passing.
- Unauthorized requests return no private tags.
- Expired and revoked consent is rejected.
- Cross-user access is denied.
- Database operations are parameterized.
- Unavailable provider data is reported accurately.
- Telegram integration preserves existing commands.
