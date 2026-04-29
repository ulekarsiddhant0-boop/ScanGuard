"""WhatWeb text and JSON parser."""

from __future__ import annotations

import json
import re
from pathlib import Path

from scanguard.models import ConfidenceLevel, Finding, SeverityLevel
from scanguard.parsers.base import BaseParser
from scanguard.utils.hashing import stable_identifier

VERSION_PATTERN = re.compile(r"\b\d+(?:\.\d+){1,}\b")

DISPLAY_NAME_OVERRIDES = {
    "asp.net": "ASP.NET",
    "httpserver": "HTTP Server",
    "jquery": "jQuery",
    "php": "PHP",
}

IGNORED_PLUGINS = {
    "country",
    "cookies",
    "ip",
    "title",
}


class WhatWebParser(BaseParser):
    """Parse WhatWeb JSON or text output into normalized findings."""

    parser_type = "whatweb"

    def parse(self, file_path: Path) -> list[Finding]:
        content = file_path.read_text(encoding="utf-8")
        if self._looks_like_json(file_path, content):
            try:
                return self._parse_json(content, file_path)
            except json.JSONDecodeError:
                pass
        return self._parse_text(content, file_path)

    def _parse_json(self, content: str, file_path: Path) -> list[Finding]:
        payload = json.loads(content)
        rows = payload if isinstance(payload, list) else [payload]

        findings: list[Finding] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            target = str(row.get("target") or row.get("url") or "unknown-asset")
            plugins = row.get("plugins") or {}
            if not isinstance(plugins, dict):
                continue

            for plugin_name, details in plugins.items():
                evidence_details = self._extract_detail_strings(details)
                versions = self._extract_versions(details)
                finding = self._finding_for_plugin(
                    plugin_name,
                    target,
                    versions,
                    evidence_details,
                    file_path,
                )
                if finding is not None:
                    findings.append(finding)
        return findings

    def _parse_text(self, content: str, file_path: Path) -> list[Finding]:
        findings: list[Finding] = []
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if "[" not in line or "]" not in line:
                continue

            target = line.split()[0].strip()
            seen_plugins: set[str] = set()
            for plugin_name, raw_value in re.findall(r"([A-Za-z0-9_.-]+)\[([^\]]+)\]", line):
                plugin_key = plugin_name.lower()
                if plugin_key in seen_plugins:
                    continue
                seen_plugins.add(plugin_key)

                versions = self._extract_versions(raw_value)
                finding = self._finding_for_plugin(
                    plugin_name,
                    target,
                    versions,
                    [raw_value],
                    file_path,
                )
                if finding is not None:
                    findings.append(finding)
        return findings

    @staticmethod
    def _looks_like_json(file_path: Path, content: str) -> bool:
        return file_path.suffix.lower() == ".json" or content.lstrip().startswith(("[", "{"))

    @classmethod
    def _finding_for_plugin(
        cls,
        plugin_name: str,
        target: str,
        versions: list[str],
        evidence_details: list[str],
        file_path: Path,
    ) -> Finding | None:
        normalized_name = plugin_name.strip().lower()
        if normalized_name in IGNORED_PLUGINS or not versions:
            return None

        display_name = DISPLAY_NAME_OVERRIDES.get(normalized_name, plugin_name.strip())
        title, severity = cls._title_and_severity_for(display_name, normalized_name, versions)

        evidence = [f"WhatWeb plugin detected: {display_name}"]
        evidence.extend(f"WhatWeb detail: {detail}" for detail in evidence_details)
        evidence.append(f"Version(s): {', '.join(versions)}")

        return Finding(
            id=stable_identifier("whatweb", normalized_name, target, title, ",".join(versions)),
            title=title,
            description=cls._description_for(title, display_name),
            affected_asset=target,
            affected_endpoint=target if target.startswith(("http://", "https://")) else None,
            protocol="http",
            evidence=evidence,
            scanner_source="whatweb",
            raw_source_file=str(file_path),
            confidence=ConfidenceLevel.LIKELY,
            severity=severity,
            business_impact=(
                "Version disclosure can simplify targeted reconnaissance and may reveal outdated"
                " application components that need review."
            ),
            technical_impact=(
                "WhatWeb identified technology metadata in HTTP responses or page content that"
                " exposed specific component versions."
            ),
            safe_reproduction_summary=(
                "Revisit the same page during authorized testing and confirm the disclosed version"
                " with a browser, headers, or static page content review."
            ),
            remediation=cls._remediation_for(title),
        )

    @staticmethod
    def _title_and_severity_for(
        display_name: str, normalized_name: str, versions: list[str]
    ) -> tuple[str, SeverityLevel]:
        if normalized_name == "jquery" and any(version.startswith(("1.", "2.")) for version in versions):
            return "Outdated jQuery Library", SeverityLevel.LOW
        if normalized_name == "php" and any(version.startswith("5.") for version in versions):
            return "PHP EOL Version Exposure", SeverityLevel.MEDIUM
        return f"Technology Version Disclosure: {display_name}", SeverityLevel.LOW

    @staticmethod
    def _description_for(title: str, display_name: str) -> str:
        if title == "Outdated jQuery Library":
            return "WhatWeb detected a legacy jQuery release that should be reviewed for upgrade."
        if title == "PHP EOL Version Exposure":
            return "WhatWeb detected a PHP 5.x version disclosure indicating an end-of-life runtime."
        return (
            f"WhatWeb exposed version information for {display_name}, which may assist targeted"
            " vulnerability research."
        )

    @staticmethod
    def _remediation_for(title: str) -> str:
        if title == "Outdated jQuery Library":
            return "Upgrade jQuery to a supported release and remove unused legacy front-end code."
        if title == "PHP EOL Version Exposure":
            return "Upgrade PHP to a supported release and retire the exposed PHP 5.x runtime."
        return "Minimize unnecessary version disclosure and verify the exposed component is fully patched."

    @classmethod
    def _extract_versions(cls, details: object) -> list[str]:
        versions: list[str] = []

        if isinstance(details, dict):
            for key in ("version", "versions"):
                value = details.get(key)
                if isinstance(value, str):
                    versions.append(value)
                elif isinstance(value, list):
                    versions.extend(str(item) for item in value if item)
            for detail in cls._extract_detail_strings(details):
                versions.extend(VERSION_PATTERN.findall(detail))
        elif isinstance(details, list):
            for item in details:
                versions.extend(cls._extract_versions(item))
        elif details:
            versions.extend(VERSION_PATTERN.findall(str(details)))

        return cls._dedupe_strings(versions)

    @classmethod
    def _extract_detail_strings(cls, details: object) -> list[str]:
        if isinstance(details, dict):
            values: list[str] = []
            for key in ("string", "strings"):
                value = details.get(key)
                if isinstance(value, str):
                    values.append(value)
                elif isinstance(value, list):
                    values.extend(str(item) for item in value if item)
            return cls._dedupe_strings(values)
        if isinstance(details, list):
            return cls._dedupe_strings(str(item) for item in details if item)
        if details:
            return [str(details)]
        return []

    @staticmethod
    def _dedupe_strings(values: object) -> list[str]:
        cleaned: list[str] = []
        for value in values:
            candidate = str(value).strip()
            if candidate and candidate not in cleaned:
                cleaned.append(candidate)
        return cleaned
