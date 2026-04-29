from __future__ import annotations

import re

from vulnreport.models import ConfidenceLevel, Finding, SeverityDecision, SeverityLevel

SEVERITY_ORDER = {
    SeverityLevel.INFO: 0,
    SeverityLevel.LOW: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.HIGH: 3,
    SeverityLevel.CRITICAL: 4,
}


def apply_severity_rules(finding: Finding) -> SeverityDecision:
    title = finding.title.lower()
    evidence = " ".join(finding.evidence).lower()
    combined = f"{title} {evidence}"

    if "sql injection" in combined:
        if finding.confidence == ConfidenceLevel.CONFIRMED or "confirmed" in combined:
            return SeverityDecision(
                severity=SeverityLevel.CRITICAL,
                rationale="Injection is confirmed by evidence and can directly impact data integrity.",
                rule_name="confirmed_sql_injection",
            )
        return SeverityDecision(
            severity=SeverityLevel.HIGH,
            rationale="SQL injection is a serious server-side injection class, but confirmation is incomplete.",
            rule_name="suspected_sql_injection",
        )

    if "cross-site scripting" in combined or re.search(r"\bxss\b", combined):
        if "stored" in combined or "persistent" in combined:
            return SeverityDecision(
                severity=SeverityLevel.HIGH,
                rationale="Stored XSS can impact multiple users and enable persistent client-side compromise.",
                rule_name="stored_xss",
            )
        return SeverityDecision(
            severity=SeverityLevel.MEDIUM,
            rationale="Reflected or DOM-style XSS typically requires user interaction but remains impactful.",
            rule_name="reflected_xss",
        )

    if "open ftp" in combined or (finding.protocol == "ftp" and "open" in combined):
        if "anonymous" in combined:
            return SeverityDecision(
                severity=SeverityLevel.HIGH,
                rationale="Exposed FTP combined with anonymous access materially increases exposure risk.",
                rule_name="ftp_anonymous",
            )
        return SeverityDecision(
            severity=SeverityLevel.MEDIUM,
            rationale="Internet-facing FTP expands attack surface and often lacks modern protections.",
            rule_name="ftp_open",
        )

    if "tls" in combined or "cipher" in combined or "ssl" in combined:
        if any(token in combined for token in ("sslv2", "sslv3", "rc4", "3des")):
            return SeverityDecision(
                severity=SeverityLevel.HIGH,
                rationale="Deprecated protocols and ciphers create material cryptographic risk.",
                rule_name="legacy_tls_high_risk",
            )
        if any(token in combined for token in ("tlsv1.0", "tlsv1.1", "weak")):
            return SeverityDecision(
                severity=SeverityLevel.MEDIUM,
                rationale="Weak TLS posture weakens transport security, though risk depends on exposure and fallback behavior.",
                rule_name="legacy_tls_medium_risk",
            )

    if "admin panel" in combined or "administrative interface" in combined:
        return SeverityDecision(
            severity=SeverityLevel.MEDIUM,
            rationale="An exposed administrative interface increases risk but does not prove unauthorized access by itself.",
            rule_name="admin_panel_exposed",
        )

    if "jquery" in combined:
        version = _extract_version(combined)
        if version and version < (3, 5, 0):
            return SeverityDecision(
                severity=SeverityLevel.MEDIUM if version < (2, 0, 0) else SeverityLevel.LOW,
                rationale="Outdated jQuery versions are often tied to known client-side issues, but exploitability depends on usage context.",
                rule_name="outdated_jquery",
            )

    if "php" in combined and "eol" in combined:
        return SeverityDecision(
            severity=SeverityLevel.HIGH,
            rationale="Confirmed end-of-life PHP versions on exposed services materially increase operational risk.",
            rule_name="php_eol",
        )

    if "missing" in combined and "header" in combined:
        return SeverityDecision(
            severity=SeverityLevel.LOW,
            rationale="Missing security headers weaken browser-side defenses but usually require additional conditions for direct impact.",
            rule_name="missing_security_header",
        )

    if "directory listing" in combined or "server version disclosure" in combined:
        return SeverityDecision(
            severity=SeverityLevel.LOW,
            rationale="Informational leakage can help attackers but is usually not directly exploitable alone.",
            rule_name="information_disclosure_low",
        )

    if finding.severity != SeverityLevel.INFO:
        return SeverityDecision(
            severity=finding.severity,
            rationale="Retaining parser-provided severity because no stronger deterministic rule matched.",
            rule_name="parser_default",
        )

    return SeverityDecision(
        severity=SeverityLevel.INFO,
        rationale="Evidence is informational or insufficient for a stronger rule-based severity assignment.",
        rule_name="fallback_info",
    )


def pick_higher_severity(left: SeverityLevel, right: SeverityLevel) -> SeverityLevel:
    return left if SEVERITY_ORDER[left] >= SEVERITY_ORDER[right] else right


def _extract_version(text: str) -> tuple[int, ...] | None:
    match = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text)
    if not match:
        return None
    return tuple(int(part) for part in match.groups(default="0"))

