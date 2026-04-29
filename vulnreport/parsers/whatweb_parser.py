from __future__ import annotations

import json
import re
from pathlib import Path

from vulnreport.models import ConfidenceLevel, SeverityLevel
from vulnreport.parsers import build_finding, load_text


def parse_whatweb(source_path: Path, asset_hint: str | None = None) -> list:
    content = load_text(source_path)
    if source_path.suffix.lower() == ".json" or content.lstrip().startswith("["):
        return _parse_whatweb_json(source_path, asset_hint)
    return _parse_whatweb_text(source_path, asset_hint)


def _parse_whatweb_json(source_path: Path, asset_hint: str | None = None) -> list:
    payload = json.loads(load_text(source_path))
    rows = payload if isinstance(payload, list) else [payload]
    findings = []
    for row in rows:
        target = row.get("target") or asset_hint or "unknown-asset"
        plugins = row.get("plugins") or {}
        for name, details in plugins.items():
            evidence = [f"WhatWeb plugin detected: {name}"]
            versions = _extract_versions(details)
            if versions:
                evidence.append(f"Version(s): {', '.join(versions)}")
            title, severity, tags = _title_for_plugin(name, versions)
            findings.append(
                build_finding(
                    title=title,
                    affected_asset=target,
                    scanner_source="whatweb",
                    raw_source_file=str(source_path),
                    evidence=evidence,
                    protocol="http",
                    confidence=ConfidenceLevel.LIKELY,
                    severity=severity,
                    business_impact="Technology fingerprinting can expose outdated components and aid attacker recon.",
                    technical_impact="WhatWeb detected a web technology or version disclosure.",
                    reproduction_steps_safe=["Validate the fingerprint with a browser or safe header inspection."],
                    remediation="Upgrade outdated components and minimize unnecessary version disclosure.",
                    tags=tags,
                )
            )
    return findings


def _parse_whatweb_text(source_path: Path, asset_hint: str | None = None) -> list:
    findings = []
    for line in load_text(source_path).splitlines():
        if "[" not in line or "]" not in line:
            continue
        target = asset_hint or line.split()[0].strip()
        plugin_tokens = re.findall(r"([A-Za-z0-9_.-]+)\[([^\]]+)\]", line)
        for name, value in plugin_tokens:
            versions = [value]
            title, severity, tags = _title_for_plugin(name, versions)
            findings.append(
                build_finding(
                    title=title,
                    affected_asset=target,
                    scanner_source="whatweb",
                    raw_source_file=str(source_path),
                    evidence=[f"WhatWeb text fingerprint: {name}[{value}]"],
                    protocol="http",
                    confidence=ConfidenceLevel.LIKELY,
                    severity=severity,
                    business_impact="Technology disclosure can increase recon value and indicate outdated software.",
                    technical_impact="The application fingerprint exposed technology metadata in HTTP responses.",
                    reproduction_steps_safe=["Revisit the page and review response headers or source safely."],
                    remediation="Upgrade legacy components and reduce version disclosure where feasible.",
                    tags=tags,
                )
            )
    return findings


def _extract_versions(details: object) -> list[str]:
    if isinstance(details, dict):
        versions = details.get("version") or details.get("versions") or []
        if isinstance(versions, str):
            return [versions]
        return [str(item) for item in versions if item]
    if isinstance(details, list):
        return [str(item) for item in details if item]
    if details:
        return [str(details)]
    return []


def _title_for_plugin(name: str, versions: list[str]) -> tuple[str, SeverityLevel, list[str]]:
    lowered = name.lower()
    combined_versions = " ".join(versions).lower()
    if lowered == "jquery":
        return ("Outdated jQuery Library", SeverityLevel.LOW, ["jquery"])
    if lowered == "php" and re.search(r"\b5\.", combined_versions):
        return ("PHP EOL Version Exposure", SeverityLevel.MEDIUM, ["php", "eol"])
    return (f"Technology Fingerprint: {name}", SeverityLevel.INFO, [lowered])

