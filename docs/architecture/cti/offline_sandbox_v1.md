# SHERLOCK - Offline Sandbox Foundation

Version: 1.0-dev
Status: Prototype verified
Architecture baseline: 3330a4e

## Objective

Provide an isolated offline environment
for future intelligence metadata processing.

## Runtime environment

- Kali Linux Rolling
- Linux namespaces
- Bubblewrap 0.13.1
- Python standard library
- AppArmor enabled on host

## Implemented controls

- Separate user namespace
- Separate PID namespace
- Separate network namespace
- Separate mount namespace
- Separate IPC namespace
- Separate UTS namespace
- Read-only system mount
- Empty temporary home directory
- Temporary writable storage
- Dropped process capabilities
- Cleared environment
- Fixed diagnostic entry point
- Execution timeout of 15 seconds

## Verification

The sandbox probe verifies:

1. Network interface isolation.
2. Home directory isolation.
3. Capability removal.
4. Read-only system mount.
5. Sensitive environment variable exclusion.

## Test baseline

Existing regression tests: 979
Sandbox integration tests: 15
Expected total: 994

## Security limitations

The current launcher executes a fixed
diagnostic probe, not arbitrary parsers.

The probe does not establish complete
resistance to sandbox escape.

Network isolation checks are not a
comprehensive network security audit.

Inherited file descriptors require review.

CPU, memory and output limits require
additional implementation.

AppArmor is active on the host, but a
dedicated connector profile is not installed.

Tor transport is not yet implemented.

External intelligence providers are not
yet registered or approved.

## Data handling

No raw stolen credentials.
No unauthorized personal data.
No private third-party communications.
No external network access by the parser.

## Next steps

- Controlled Tor transport verification.
- Approved source registry.
- Strict metadata ingestion.
- Resource limits and negative tests.
- Mandatory authorization and audit.
