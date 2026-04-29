"""Nikto text parser."""

from __future__ import annotations

import re
from pathlib import Path

from scanguard.models import ConfidenceLevel, Finding, SeverityLevel
from scanguard.parsers.base import BaseParser
from scanguard.utils.hashing import stable_identifier

REFERENCE_PATTERN = re.compile(r"(OSVDB-\d+|CVE-\d{4}-\d+)", re.IGNORECASE)


class NiktoParser(BaseParser):
    """Parse text output from Nikto."""

    parser_type = "nikto"

    def parse(self, file_path: Path) -> list[Finding]:
        target_host: str | None = None
        findings: list[Finding] = []

        for raw_line in file_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            lowered = line.lower()
            if lowered.startswith("- target host:"):
                target_host = line.split(":", 1)[1].strip()
                continue
            if lowered.startswith("+ target ip:") and not target_host:
                target_host = line.split(":", 1)[1].strip()
                continue
            if not line.startswith("+"):
                continue
            if lowered.startswith(("+ target", "+ start", "+ end")):
                continue

            finding_text = line.lstrip("+").strip()
            title = self._title_for(finding_text)
            references = [match.upper() for match in REFERENCE_PATTERN.findall(finding_text)]

            findings.append(
                Finding(
                    id=stable_identifier("nikto", target_host or "", title, finding_text),
                    title=title,
                    description=finding_text,
                    affected_asset=target_host,
                    affected_endpoint=self._endpoint_for(finding_text),
                    evidence=[finding_text],
                    scanner_source="nikto",
                    raw_source_file=str(file_path),
                    confidence=ConfidenceLevel.LIKELY,
                    severity=self._severity_for(title, finding_text),
                    references=references,
                    technical_impact=(
                        "This condition was reported by Nikto and may indicate weak web server hardening"
                        " or legacy exposure."
                    ),
                    safe_reproduction_summary=(
                        "Review the referenced endpoint or server header in a browser or HTTP client"
                        " during authorized testing to confirm the behavior."
                    ),
                )
            )
        return findings

    @staticmethod
    def _title_for(finding_text: str) -> str:
        lowered = finding_text.lower()
        if "x-frame-options" in lowered:
            return "Missing X-Frame-Options Header"
        if "content-security-policy" in lowered or "csp" in lowered:
            return "Missing Content-Security-Policy Header"
        if "server leaks" in lowered or "server header" in lowered or lowered.startswith("server:"):
            return "Server Banner Disclosure"
        if "directory indexing" in lowered or "directory listing" in lowered:
            return "Directory Listing Enabled"
        return finding_text[:80]

    @staticmethod
    def _severity_for(title: str, finding_text: str) -> SeverityLevel:
        lowered = f"{title} {finding_text}".lower()
        if "directory listing" in lowered:
            return SeverityLevel.MEDIUM
        if "x-frame-options" in lowered or "server banner" in lowered:
            return SeverityLevel.LOW
        return SeverityLevel.LOW

    @staticmethod
    def _endpoint_for(finding_text: str) -> str | None:
        stripped = finding_text.strip()
        if not stripped.startswith("/"):
            return None
        return stripped.split(" ", 1)[0].rstrip(":")
