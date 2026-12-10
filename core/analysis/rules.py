from dataclasses import dataclass

from core.analysis.models import Severity


@dataclass(frozen=True, slots=True)
class SecurityRule:
    rule_id: str
    field: str
    insecure_value: bool
    title: str
    severity: Severity
    recommendation: str


RULES = (
    SecurityRule(
        "SEC-001",
        "ssh_root_login",
        True,
        "SSH root login enabled",
        Severity.HIGH,
        "Disable direct root login via SSH.",
    ),
    SecurityRule(
        "SEC-002",
        "ssh_password_auth",
        True,
        "SSH password authentication enabled",
        Severity.MEDIUM,
        "Prefer managed SSH key authentication.",
    ),
    SecurityRule(
        "SEC-003",
        "firewall_enabled",
        False,
        "Firewall disabled",
        Severity.HIGH,
        "Enable and configure the host firewall.",
    ),
    SecurityRule(
        "SEC-004",
        "tls_1_0_enabled",
        True,
        "Deprecated TLS 1.0 enabled",
        Severity.MEDIUM,
        "Disable TLS 1.0.",
    ),
    SecurityRule(
        "SEC-005",
        "tls_1_1_enabled",
        True,
        "Deprecated TLS 1.1 enabled",
        Severity.MEDIUM,
        "Disable TLS 1.1.",
    ),
    SecurityRule(
        "SEC-006",
        "audit_logging_enabled",
        False,
        "Audit logging disabled",
        Severity.HIGH,
        "Enable security audit logging.",
    ),
    SecurityRule(
        "SEC-007",
        "automatic_updates",
        False,
        "Automatic updates disabled",
        Severity.MEDIUM,
        "Establish a managed security update policy.",
    ),
    SecurityRule(
        "SEC-008",
        "debug_enabled",
        True,
        "Application debug mode enabled",
        Severity.MEDIUM,
        "Disable debug mode outside development.",
    ),
)
