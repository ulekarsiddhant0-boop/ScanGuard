from __future__ import annotations

import re
from pathlib import Path

from vulnreport.models import ConfidenceLevel, SeverityLevel
from vulnreport.parsers import build_finding, load_text


def parse_nikto_text(source_path: Path, asset_hint: str | None = None) -> list:
    asset = asset_hint or "unknown-asset"
    findings = []
    content = load_text(source_path)
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("- Target Host:"):
            asset = asset_hint or stripped.split(":", 1)[1].strip()
            continue
        if not stripped.startswith("+ "):
            continue
        body = stripped[2:].strip()
        title = _title_from_line(body)
        endpoint = _endpoint_from_line(body)
        findings.append(
            build_finding(
                title=title,
                affected_asset=asset,
                affected_endpoint=endpoint,
                scanner_source="nikto",
                raw_source_file=str(source_path),
                evidence=[body],
                protocol="http",
                confidence=ConfidenceLevel.POSSIBLE,
                severity=SeverityLevel.LOW,
                business_impact="The issue may expose additional attack surface or information and needs validation.",
                technical_impact="Nikto reported a web configuration or content concern.",
                reproduction_steps_safe=[
                    "Review the affected path in a browser or with a safe HTTP HEAD/GET request.",
                ],
                remediation="Confirm the finding and harden the web server or application configuration as needed.",
            )
        )
    return findings


def _title_from_line(body: str) -> str:
    lowered = body.lower()
    if "x-frame-options" in lowered:
        return "Missing X-Frame-Options Header"
    if "x-content-type-options" in lowered:
        return "Missing X-Content-Type-Options Header"
    if "server leaks inodes" in lowered or "server" in lowered and "version" in lowered:
        return "Server Version Disclosure"
    if "directory indexing" in lowered:
        return "Directory Listing Enabled"
    if "admin" in lowered:
        return "Potential Exposed Admin Panel"
    return "Nikto Finding"


def _endpoint_from_line(body: str) -> str | None:
    match = re.search(r"(/[\w\-./?=&%]+)", body)
    return match.group(1) if match else None

