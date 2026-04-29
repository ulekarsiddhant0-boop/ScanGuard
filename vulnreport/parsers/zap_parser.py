from __future__ import annotations

import json
from pathlib import Path

from vulnreport.models import ConfidenceLevel, SeverityLevel
from vulnreport.parsers import build_finding, split_asset_and_endpoint

_RISKCODE_MAP = {
    "3": SeverityLevel.HIGH,
    "2": SeverityLevel.MEDIUM,
    "1": SeverityLevel.LOW,
    "0": SeverityLevel.INFO,
}

_CONFIDENCE_MAP = {
    "high": ConfidenceLevel.CONFIRMED,
    "medium": ConfidenceLevel.LIKELY,
    "low": ConfidenceLevel.POSSIBLE,
    "false positive": ConfidenceLevel.INFORMATIONAL,
}


def parse_zap_json(source_path: Path, asset_hint: str | None = None) -> list:
    payload = json.loads(source_path.read_text(encoding="utf-8", errors="replace"))
    findings = []
    sites = payload.get("site") or []
    if isinstance(sites, dict):
        sites = [sites]

    for site in sites:
        base = site.get("@name") or site.get("name") or asset_hint or "unknown-asset"
        alerts = site.get("alerts") or []
        if isinstance(alerts, dict):
            alerts = [alerts]
        for alert in alerts:
            instances = alert.get("instances") or []
            if isinstance(instances, dict):
                instances = [instances]
            if not instances:
                instances = [{"uri": base}]
            for instance in instances:
                uri = instance.get("uri") or base
                asset, endpoint = split_asset_and_endpoint(uri)
                evidence = []
                for value in (
                    instance.get("method"),
                    instance.get("param"),
                    instance.get("evidence"),
                    alert.get("desc"),
                    alert.get("otherinfo"),
                ):
                    if value:
                        evidence.append(str(value))
                findings.append(
                    build_finding(
                        title=alert.get("alert") or "OWASP ZAP Finding",
                        affected_asset=asset,
                        affected_endpoint=endpoint,
                        scanner_source="zap",
                        raw_source_file=str(source_path),
                        evidence=evidence,
                        protocol=_protocol_from_uri(uri),
                        confidence=_CONFIDENCE_MAP.get(
                            str(alert.get("confidence", "medium")).lower(),
                            ConfidenceLevel.LIKELY,
                        ),
                        severity=_severity_from_alert(alert),
                        cwe=_normalize_cwe(alert.get("cweid")),
                        owasp_category=alert.get("wascid"),
                        business_impact="A web application issue was identified in ZAP output and should be validated against the target workflow.",
                        technical_impact="The alert was generated from HTTP traffic analysis performed by OWASP ZAP.",
                        reproduction_steps_safe=[
                            f"Review the affected request/response at {uri} using read-only HTTP inspection.",
                        ],
                        remediation=alert.get("solution") or "Apply the remediation guidance relevant to the affected control.",
                        references=_split_references(alert.get("reference")),
                        false_positive_notes=alert.get("otherinfo"),
                    )
                )
    return findings


def _severity_from_alert(alert: dict) -> SeverityLevel:
    riskcode = str(alert.get("riskcode", "0"))
    if riskcode in _RISKCODE_MAP:
        return _RISKCODE_MAP[riskcode]
    riskdesc = str(alert.get("riskdesc", "info")).lower()
    for keyword, severity in (
        ("high", SeverityLevel.HIGH),
        ("medium", SeverityLevel.MEDIUM),
        ("low", SeverityLevel.LOW),
    ):
        if keyword in riskdesc:
            return severity
    return SeverityLevel.INFO


def _protocol_from_uri(uri: str) -> str | None:
    if uri.startswith("https://"):
        return "https"
    if uri.startswith("http://"):
        return "http"
    return None


def _normalize_cwe(value: object) -> str | None:
    if value in (None, "", "0"):
        return None
    return f"CWE-{value}"


def _split_references(value: object) -> list[str]:
    if not value:
        return []
    if isinstance(value, list):
        return [str(item) for item in value if item]
    return [line.strip() for line in str(value).splitlines() if line.strip()]

