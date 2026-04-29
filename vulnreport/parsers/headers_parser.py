from __future__ import annotations

from pathlib import Path

from vulnreport.models import ConfidenceLevel, SeverityLevel
from vulnreport.parsers import build_finding, load_text

_RECOMMENDED_HEADERS = {
    "strict-transport-security": "Missing Strict-Transport-Security Header",
    "content-security-policy": "Missing Content-Security-Policy Header",
    "x-frame-options": "Missing X-Frame-Options Header",
    "x-content-type-options": "Missing X-Content-Type-Options Header",
    "referrer-policy": "Missing Referrer-Policy Header",
    "permissions-policy": "Missing Permissions-Policy Header",
}


def parse_headers_text(source_path: Path, asset_hint: str | None = None) -> list:
    content = load_text(source_path)
    header_map: dict[str, str] = {}
    asset = asset_hint or "unknown-asset"
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or ":" not in stripped:
            continue
        name, value = stripped.split(":", 1)
        key = name.strip().lower()
        header_map[key] = value.strip()
        if key == "host" and not asset_hint:
            asset = value.strip()

    findings = []
    for key, title in _RECOMMENDED_HEADERS.items():
        if key in header_map:
            continue
        findings.append(
            build_finding(
                title=title,
                affected_asset=asset,
                scanner_source="headers",
                raw_source_file=str(source_path),
                evidence=[f"Header {key} was not present in the provided response data."],
                protocol="http",
                confidence=ConfidenceLevel.LIKELY,
                severity=SeverityLevel.LOW,
                business_impact="Missing browser-side controls can increase exposure to clickjacking, MIME confusion, or content injection.",
                technical_impact="The response did not include a recommended security header.",
                reproduction_steps_safe=["Capture the response headers again using a safe GET or HEAD request."],
                remediation=f"Add the {key} header with a policy appropriate for the application.",
                tags=["headers"],
            )
        )

    if "server" in header_map:
        findings.append(
            build_finding(
                title="Server Version Disclosure",
                affected_asset=asset,
                scanner_source="headers",
                raw_source_file=str(source_path),
                evidence=[f"Server header: {header_map['server']}"],
                protocol="http",
                confidence=ConfidenceLevel.LIKELY,
                severity=SeverityLevel.LOW,
                business_impact="Version disclosure can improve attacker reconnaissance efficiency.",
                technical_impact="The response includes backend server identification details.",
                reproduction_steps_safe=["Review response headers from the affected host."],
                remediation="Suppress detailed server version headers where operationally feasible.",
            )
        )

    if "x-powered-by" in header_map:
        findings.append(
            build_finding(
                title="Technology Version Disclosure",
                affected_asset=asset,
                scanner_source="headers",
                raw_source_file=str(source_path),
                evidence=[f"X-Powered-By header: {header_map['x-powered-by']}"],
                protocol="http",
                confidence=ConfidenceLevel.LIKELY,
                severity=SeverityLevel.LOW,
                business_impact="Application stack disclosure can aid targeted exploitation research.",
                technical_impact="The response discloses implementation framework details.",
                reproduction_steps_safe=["Review response headers from the affected host."],
                remediation="Remove or generalize X-Powered-By disclosures in production responses.",
            )
        )

    return findings

