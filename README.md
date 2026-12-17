# SHERLOCK | UZ-INT

### Cyber Intelligence & Security Research Platform

![Python](https://img.shields.io/badge/Python-3.14-blue)
![Aiogram](https://img.shields.io/badge/Aiogram-3.34-blue)
![Tests](https://img.shields.io/badge/Tests-355%20passed-brightgreen)
![Status](https://img.shields.io/badge/Status-In%20Development-orange)

## Overview

SHERLOCK is a Python-based Telegram bot and security
research platform designed for authorized OSINT,
technical metadata analysis and defensive security assessment.

## Implemented Features

| Component | Status |
|---|---|
| Phone Metadata Analysis | Implemented |
| Email Intelligence | Implemented |
| DNS Security Analysis | Implemented |
| Authorization Engine | Implemented |
| Asset Inventory | Implemented |
| Evidence Integrity | Implemented |
| Configuration Analysis | Implemented |
| Risk Assessment | Implemented |
| Audit Hash Chain | Implemented |
| Security Reporting | Implemented |
| Consent Data Models | Implemented |
| Contact Tags | In Development |
| Phone Reputation | Planned |

Security engine components are currently backend modules.
Full Telegram integration is under development.

## Technology Stack

- Python
- Aiogram
- Phonenumbers
- HTTPX
- Pydantic
- DNSPython
- Pytest
- Git and GitHub

## Security Architecture

- Deny-by-default authorization
- SHA-256 evidence integrity verification
- Hash-chained audit records
- Fail-closed audit integration
- Strict JSON validation
- Concurrent operation testing
- Consent-based privacy architecture

## Project Structure

    UZ-INT/
    ├── bot/
    ├── modules/
    ├── core/
    ├── security/
    ├── database/
    ├── reports/
    ├── tests/
    └── docs/

## Testing

Latest verified development checkpoint:

- 355 automated tests passed
- Dependency checks passed
- Regression checks passed

    python -m pytest -q

## Privacy and Responsible Use

This project is intended for authorized security research,
educational laboratories and privacy-preserving analysis.

It does not support unauthorized access to private
contact databases or leaked personal information.

Never commit API tokens or private credentials.

## Development Status

Active research and development.

The main branch contains the initial Telegram bot.
Advanced security components are maintained in
development branches.

## Author

Jasurbek Hasanov

Information Security and Cybersecurity Research
