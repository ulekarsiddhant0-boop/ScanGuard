"""Nuclei JSONL parser."""

from __future__ import annotations

import json
from pathlib import Path

from scanguard.models import ConfidenceLevel, Finding, SeverityLevel
from scanguard.parsers.base import BaseParser
from scanguard.utils.hashing import stable_identifier

NUCLEI_SEVERITY_MAP = {
    "critical": SeverityLevel.CRITICAL,
    "high": SeverityLevel.HIGH,
    "medium": SeverityLevel.MEDIUM,
    "low": SeverityLevel.LOW,
    "info": SeverityLevel.INFO,
    "informational": SeverityLevel.INFO,
}


class NucleiParser(BaseParser):
    """Parse Nuclei JSONL scan output."""

    parser_type = "nuclei"

    def parse(self, file_path: Path) -> list[Finding]:
        findings: list[Finding] = []
        for raw_line in file_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue

            info = item.get("info") or {}
            title = info.get("name") or item.get("template-id") or "Unnamed Nuclei Finding"
            severity = NUCLEI_SEVERITY_MAP.get(str(info.get("severity", "info")).lower(), SeverityLevel.INFO)
            matched_at = item.get("matched-at") or item.get("host")
            host = item.get("host") or matched_at
            matcher_name = item.get("matcher-name")
            extracted_results = item.get("extracted-results") or []
            references = info.get("reference") or info.get("references") or []
            if isinstance(references, str):
                references = [references]
            tags = info.get("tags")
            evidence = [
                f"Template ID: {item.get('template-id', 'unknown')}",
                f"Nuclei type: {item.get('type', 'unknown')}",
            ]
            if matcher_name:
                evidence.append(f"Matcher: {matcher_name}")
            if matched_at:
                evidence.append(f"Matched at: {matched_at}")
            evidence.extend(f"Extracted result: {result}" for result in extracted_results)
            if tags:
                evidence.append(f"Tags: {tags}")

            findings.append(
                Finding(
                    id=stable_identifier(
                        "nuclei",
                        str(item.get("template-id", "")),
                        str(host or ""),
                        str(matched_at or ""),
                    ),
                    title=title,
                    description=info.get("description")
                    or f"Nuclei template {item.get('template-id', 'unknown')} reported this condition.",
                    affected_asset=str(host) if host else None,
                    affected_endpoint=str(matched_at) if matched_at else None,
                    evidence=evidence,
                    scanner_source="nuclei",
                    raw_source_file=str(file_path),
                    confidence=self._confidence_for(severity, extracted_results),
                    severity=severity,
                    remediation=info.get("remediation"),
                    references=[str(reference) for reference in references],
                    technical_impact=(
                        "This issue was identified by a Nuclei template and should be reviewed in the"
                        " context of the affected endpoint and application function."
                    ),
                    safe_reproduction_summary=(
                        "Re-run the same approved template or review the affected endpoint response"
                        " to confirm the reported behavior."
                    ),
                )
            )
        return findings

    @staticmethod
    def _confidence_for(severity: SeverityLevel, extracted_results: list[object]) -> ConfidenceLevel:
        if extracted_results and severity in {SeverityLevel.HIGH, SeverityLevel.CRITICAL}:
            return ConfidenceLevel.CONFIRMED
        if extracted_results:
            return ConfidenceLevel.LIKELY
        if severity is SeverityLevel.INFO:
            return ConfidenceLevel.INFORMATIONAL
        return ConfidenceLevel.LIKELY
