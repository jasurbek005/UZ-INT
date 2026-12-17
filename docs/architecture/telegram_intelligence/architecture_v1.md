# SHERLOCK - Telegram Intelligence

Version: 1.0-dev
Status: Proposed

## Objective

Analyze authorized Telegram metadata
and observable communication relationships.

## Supported analysis modes

1. Public aggregate interaction analysis.
2. Authorized local account export analysis.
3. Synthetic laboratory graph analysis.

## Graph entities

- Account node
- Conversation node
- Observed interaction edge
- Observation timestamp
- Interaction count
- Evidence source

## Relationship semantics

An observed interaction does not prove
friendship, private communication or identity.

Contact list membership and conversation
participation are distinct relationship types.

## Privacy requirements

Do not retrieve another account's private
conversation participants using only its ID.

Do not collect authentication codes,
session files or third-party credentials.

Account exports are processed locally.

Message content is excluded from reports.

Use pseudonymous graph identifiers by default.

Do not transmit raw account exports
to the Telegram bot.

## Output

- Authorized relationship summary
- Conversation count
- Interaction frequency
- Pseudonymous relationship graph
- Source provenance
- Analysis limitations

## Acceptance criteria

- Reject unauthorized account analysis.
- Reject malformed input.
- Preserve cross-user isolation.
- Exclude message content from output.
- Do not fabricate relationships.
- Preserve existing regression tests.
