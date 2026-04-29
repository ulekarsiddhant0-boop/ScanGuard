"""Rule-based severity assignment."""

from __future__ import annotations

from scanguard.models import Finding, SeverityLevel

SEVERITY_ORDER = {
    SeverityLevel.INFO: 0,
    SeverityLevel.LOW: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.HIGH: 3,
    SeverityLevel.CRITICAL: 4,
}


def highest_severity(*values: SeverityLevel) -> SeverityLevel:
    """Return the highest severity in a set."""

    return max(values, key=lambda value: SEVERITY_ORDER[value], default=SeverityLevel.INFO)


def determine_severity(finding: Finding) -> SeverityLevel:
    """Apply deterministic severity rules without relying on AI."""

    text = " ".join(
        [
            finding.title.lower(),
            finding.description.lower(),
            " ".join(item.lower() for item in finding.evidence),
        ]
    )

    if "remote code execution" in text or "authentication bypass" in text:
        return SeverityLevel.CRITICAL
    if "sql injection" in text and "data" in text:
        return SeverityLevel.CRITICAL
    if "sql injection" in text or "stored xss" in text or "telnet service exposed" in text:
        return SeverityLevel.HIGH
    if "anonymous ftp" in text or "dangerous http methods" in text:
        return SeverityLevel.HIGH
    if "missing strict-transport-security" in text:
        return SeverityLevel.MEDIUM
    if "ftp service exposed" in text or "smb service exposed" in text or "rdp service exposed" in text:
        return SeverityLevel.MEDIUM
    if "directory listing" in text or "weak tls" in text or "missing content-security-policy" in text:
        return SeverityLevel.MEDIUM
    if "missing x-frame-options" in text or "missing x-content-type-options" in text:
        return SeverityLevel.LOW
    if "server banner disclosure" in text or "x-powered-by disclosure" in text:
        return SeverityLevel.LOW
    if finding.title.lower().startswith("open port"):
        return SeverityLevel.INFO
    if "technology" in text or "fingerprint" in text or "certificate" in text:
        return SeverityLevel.INFO
    return finding.severity


def apply_severity_rules(finding: Finding) -> Finding:
    """Return a finding with rule-based severity applied."""

    severity = determine_severity(finding)
    return finding.model_copy(update={"severity": highest_severity(finding.severity, severity)})
