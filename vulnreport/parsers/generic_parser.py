from __future__ import annotations

import csv
import json
import re
from pathlib import Path

from defusedxml.ElementTree import parse as safe_xml_parse

from vulnreport.models import ConfidenceLevel, SeverityLevel
from vulnreport.parsers import build_finding, load_text, split_asset_and_endpoint


def parse_generic_notes(source_path: Path, asset_hint: str | None = None) -> list:
    text = load_text(source_path).strip()
    if not text:
        return []
    asset = asset_hint or source_path.stem
    return [
        build_finding(
            title="Generic Assessment Note",
            affected_asset=asset,
            scanner_source="generic",
            raw_source_file=str(source_path),
            evidence=[text],
            confidence=ConfidenceLevel.INFORMATIONAL,
            severity=SeverityLevel.INFO,
            business_impact="Analyst notes may highlight areas that need manual follow-up.",
            technical_impact="Unstructured notes were imported for analyst review.",
            reproduction_steps_safe=["Review the note contents and confirm them against approved evidence sources."],
            remediation="Convert validated notes into structured findings or track them as observations.",
            tags=["notes"],
        )
    ]


def parse_custom_csv(source_path: Path, asset_hint: str | None = None) -> list:
    findings = []
    with source_path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            asset = row.get("affected_asset") or asset_hint or "unknown-asset"
            findings.append(
                build_finding(
                    title=row.get("title") or "Custom Imported Finding",
                    affected_asset=asset,
                    affected_endpoint=row.get("affected_endpoint") or None,
                    scanner_source=row.get("scanner_source") or "csv",
                    raw_source_file=str(source_path),
                    evidence=_split_multivalue(row.get("evidence")),
                    affected_port=_maybe_int(row.get("affected_port")),
                    protocol=row.get("protocol") or None,
                    confidence=_parse_confidence(row.get("confidence")),
                    severity=_parse_severity(row.get("severity")),
                    cvss_score=_maybe_float(row.get("cvss_score")),
                    cwe=row.get("cwe") or None,
                    owasp_category=row.get("owasp_category") or None,
                    business_impact=row.get("business_impact") or "Needs manual verification.",
                    technical_impact=row.get("technical_impact") or "No technical impact statement available.",
                    reproduction_steps_safe=_split_multivalue(row.get("reproduction_steps_safe")),
                    remediation=row.get("remediation") or "Needs manual review.",
                    references=_split_multivalue(row.get("references")),
                    false_positive_notes=row.get("false_positive_notes") or None,
                    tags=_split_multivalue(row.get("tags")),
                )
            )
    return findings


def parse_tls_output(source_path: Path, asset_hint: str | None = None) -> list:
    content = load_text(source_path)
    asset = asset_hint or source_path.stem
    findings = []
    weak_lines = [
        line.strip()
        for line in content.splitlines()
        if any(token in line.lower() for token in ("sslv2", "sslv3", "tlsv1.0", "tlsv1.1", "rc4", "3des"))
    ]
    if weak_lines:
        findings.append(
            build_finding(
                title="Weak TLS Configuration",
                affected_asset=asset,
                scanner_source="tls",
                raw_source_file=str(source_path),
                evidence=weak_lines,
                protocol="tls",
                confidence=ConfidenceLevel.LIKELY,
                severity=SeverityLevel.MEDIUM,
                business_impact="Weak transport settings can reduce confidentiality and integrity protections for users.",
                technical_impact="The scan output indicates deprecated protocols or ciphers remain enabled.",
                reproduction_steps_safe=["Review the approved TLS scan output and verify the negotiated protocols manually."],
                remediation="Disable deprecated protocols and weak ciphers, then retest the service.",
                tags=["tls"],
            )
        )
    return findings


def parse_burp_simple(source_path: Path, asset_hint: str | None = None) -> list:
    content = load_text(source_path)
    if source_path.suffix.lower() == ".json" or content.lstrip().startswith("["):
        return _parse_burp_json(source_path, asset_hint)
    return _parse_burp_xml(source_path, asset_hint)


def _parse_burp_xml(source_path: Path, asset_hint: str | None = None) -> list:
    findings = []
    tree = safe_xml_parse(source_path)
    root = tree.getroot()
    for issue in root.findall(".//issue"):
        host = issue.findtext("host") or asset_hint or "unknown-asset"
        path = issue.findtext("path")
        severity = _parse_severity(issue.findtext("severity"))
        confidence = _parse_confidence(issue.findtext("confidence"))
        evidence = [
            value
            for value in (
                issue.findtext("issueBackground"),
                issue.findtext("issueDetail"),
                issue.findtext("remediationBackground"),
            )
            if value
        ]
        findings.append(
            build_finding(
                title=issue.findtext("name") or "Burp Suite Issue",
                affected_asset=host,
                affected_endpoint=path,
                scanner_source="burp",
                raw_source_file=str(source_path),
                evidence=evidence,
                protocol="http",
                confidence=confidence,
                severity=severity,
                business_impact="Burp issue import requires manual confirmation against the original context.",
                technical_impact="The issue was exported from Burp Suite findings data.",
                reproduction_steps_safe=["Review the affected HTTP request and response in Burp or exported artifacts."],
                remediation=issue.findtext("remediationDetail") or "Validate and remediate the reported issue.",
            )
        )
    return findings


def _parse_burp_json(source_path: Path, asset_hint: str | None = None) -> list:
    payload = json.loads(load_text(source_path))
    findings = []
    issues = payload if isinstance(payload, list) else payload.get("issues", [])
    for issue in issues:
        asset, endpoint = split_asset_and_endpoint(issue.get("url") or asset_hint)
        findings.append(
            build_finding(
                title=issue.get("name") or "Burp Suite Issue",
                affected_asset=asset,
                affected_endpoint=endpoint or issue.get("path"),
                scanner_source="burp",
                raw_source_file=str(source_path),
                evidence=_split_multivalue(issue.get("evidence") or issue.get("detail")),
                protocol="http",
                confidence=_parse_confidence(issue.get("confidence")),
                severity=_parse_severity(issue.get("severity")),
                business_impact="Burp issue import requires manual confirmation against the original context.",
                technical_impact="The issue was exported from Burp Suite findings data.",
                reproduction_steps_safe=["Review the affected request and response in Burp or the exported data."],
                remediation=issue.get("remediation") or "Validate and remediate the reported issue.",
            )
        )
    return findings


def _split_multivalue(value: object) -> list[str]:
    if not value:
        return []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str) and "||" in value:
        return [part.strip() for part in value.split("||") if part.strip()]
    return [str(value).strip()]


def _parse_severity(value: object) -> SeverityLevel:
    lowered = str(value or "info").lower()
    mapping = {
        "critical": SeverityLevel.CRITICAL,
        "high": SeverityLevel.HIGH,
        "medium": SeverityLevel.MEDIUM,
        "low": SeverityLevel.LOW,
        "info": SeverityLevel.INFO,
        "information": SeverityLevel.INFO,
        "informational": SeverityLevel.INFO,
    }
    return mapping.get(lowered, SeverityLevel.INFO)


def _parse_confidence(value: object) -> ConfidenceLevel:
    lowered = str(value or "possible").lower()
    mapping = {
        "confirmed": ConfidenceLevel.CONFIRMED,
        "certain": ConfidenceLevel.CONFIRMED,
        "likely": ConfidenceLevel.LIKELY,
        "firm": ConfidenceLevel.LIKELY,
        "tentative": ConfidenceLevel.POSSIBLE,
        "possible": ConfidenceLevel.POSSIBLE,
        "informational": ConfidenceLevel.INFORMATIONAL,
        "info": ConfidenceLevel.INFORMATIONAL,
    }
    return mapping.get(lowered, ConfidenceLevel.POSSIBLE)


def _maybe_float(value: object) -> float | None:
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _maybe_int(value: object) -> int | None:
    if value in (None, ""):
        return None
    try:
        return int(str(value))
    except ValueError:
        return None
