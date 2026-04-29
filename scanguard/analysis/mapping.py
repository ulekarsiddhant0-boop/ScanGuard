"""Map findings to CWE and OWASP categories when possible."""

from __future__ import annotations

from scanguard.models import Finding

MAPPING_RULES = [
    ("sql injection", "CWE-89", "OWASP A03:2021 - Injection"),
    ("xss", "CWE-79", "OWASP A03:2021 - Injection"),
    (
        "outdated jquery library",
        "CWE-1104",
        "OWASP A06:2021 - Vulnerable and Outdated Components",
    ),
    (
        "php eol version exposure",
        "CWE-1104",
        "OWASP A06:2021 - Vulnerable and Outdated Components",
    ),
    ("directory listing", "CWE-548", "OWASP A05:2021 - Security Misconfiguration"),
    (
        "missing x-frame-options",
        "CWE-1021",
        "OWASP A05:2021 - Security Misconfiguration",
    ),
    (
        "missing content-security-policy",
        "CWE-693",
        "OWASP A05:2021 - Security Misconfiguration",
    ),
    (
        "missing strict-transport-security",
        "CWE-319",
        "OWASP A05:2021 - Security Misconfiguration",
    ),
    (
        "x-powered-by disclosure",
        "CWE-200",
        "OWASP A05:2021 - Security Misconfiguration",
    ),
    (
        "server banner disclosure",
        "CWE-200",
        "OWASP A05:2021 - Security Misconfiguration",
    ),
    (
        "technology version disclosure",
        "CWE-200",
        "OWASP A05:2021 - Security Misconfiguration",
    ),
]


def apply_mappings(finding: Finding) -> Finding:
    """Set CWE and OWASP values when a simple deterministic match exists."""

    if finding.cwe and finding.owasp_category:
        return finding

    text = f"{finding.title} {finding.description}".lower()
    for keyword, cwe, owasp in MAPPING_RULES:
        if keyword in text:
            updates: dict[str, str] = {}
            if not finding.cwe:
                updates["cwe"] = cwe
            if not finding.owasp_category:
                updates["owasp_category"] = owasp
            if updates:
                return finding.model_copy(update=updates)
            return finding
    return finding
