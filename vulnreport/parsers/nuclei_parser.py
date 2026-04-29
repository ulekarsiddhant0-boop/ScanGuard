from __future__ import annotations

import json
from pathlib import Path

from vulnreport.models import ConfidenceLevel, SeverityLevel
from vulnreport.parsers import build_finding, split_asset_and_endpoint

_NUCLEI_SEVERITY_MAP = {
    "critical": SeverityLevel.CRITICAL,
    "high": SeverityLevel.HIGH,
    "medium": SeverityLevel.MEDIUM,
    "low": SeverityLevel.LOW,
    "info": SeverityLevel.INFO,
    "informational": SeverityLevel.INFO,
}


def parse_nuclei_jsonl(source_path: Path, asset_hint: str | None = None) -> list:
    findings = []
    with source_path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue
            payload = json.loads(line)
            info = payload.get("info", {})
            matched = payload.get("matched-at") or payload.get("url") or payload.get("host")
            asset, endpoint = split_asset_and_endpoint(matched or asset_hint)
            title = info.get("name") or payload.get("template-id") or "Nuclei Finding"
            severity = _NUCLEI_SEVERITY_MAP.get(str(info.get("severity", "info")).lower(), SeverityLevel.INFO)
            evidence = []
            for key in ("matcher-name", "matched-at", "curl-command", "extracted-results"):
                value = payload.get(key)
                if isinstance(value, list):
                    evidence.extend(str(item) for item in value if item)
                elif value:
                    evidence.append(f"{key}: {value}")
            findings.append(
                build_finding(
                    title=title,
                    affected_asset=asset,
                    affected_endpoint=endpoint,
                    scanner_source="nuclei",
                    raw_source_file=str(source_path),
                    evidence=evidence,
                    protocol=_infer_protocol(matched),
                    confidence=ConfidenceLevel.LIKELY,
                    severity=severity,
                    cwe=_normalize_cwe(info.get("classification", {}).get("cwe-id")),
                    cvss_score=_maybe_float(info.get("classification", {}).get("cvss-score")),
                    business_impact="Potential web application weakness identified by template-based validation.",
                    technical_impact="The Nuclei template matched the target response and needs analyst review.",
                    reproduction_steps_safe=_safe_repro_steps(payload),
                    remediation=info.get("remediation") or "Review the affected endpoint and apply vendor guidance.",
                    references=_collect_references(info),
                    tags=[payload.get("template-id", "nuclei")],
                )
            )
    return findings


def _infer_protocol(value: str | None) -> str | None:
    if not value:
        return None
    if value.startswith("https://"):
        return "https"
    if value.startswith("http://"):
        return "http"
    return None


def _safe_repro_steps(payload: dict) -> list[str]:
    matched = payload.get("matched-at") or payload.get("url") or payload.get("host")
    steps = []
    if matched:
        steps.append(f"Review the matched response at {matched} using approved browser or curl reads only.")
    curl_command = payload.get("curl-command")
    if curl_command:
        steps.append("Use the recorded curl command only for read-only verification after manual review.")
    return steps


def _collect_references(info: dict) -> list[str]:
    refs = info.get("reference") or []
    if isinstance(refs, str):
        return [refs]
    return [str(item) for item in refs if item]


def _maybe_float(value: object) -> float | None:
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _normalize_cwe(value: object) -> str | None:
    if value in (None, "", []):
        return None
    if isinstance(value, list):
        candidate = str(value[0])
    else:
        candidate = str(value)
    if candidate.isdigit():
        return f"CWE-{candidate}"
    return candidate.upper()

