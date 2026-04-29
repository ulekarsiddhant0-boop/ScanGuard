from __future__ import annotations

import hashlib
import re

from vulnreport.models import ConfidenceLevel, Finding, utc_now
from vulnreport.rules.severity_rules import pick_higher_severity

CONFIDENCE_ORDER = {
    ConfidenceLevel.INFORMATIONAL: 0,
    ConfidenceLevel.POSSIBLE: 1,
    ConfidenceLevel.LIKELY: 2,
    ConfidenceLevel.CONFIRMED: 3,
}


def fingerprint_finding(finding: Finding) -> str:
    asset = (finding.affected_asset or "").strip().lower()
    endpoint = (finding.affected_endpoint or "").strip().lower()
    port = str(finding.affected_port or "")
    title = re.sub(r"\s+", " ", finding.title.strip().lower())
    cwe = (finding.cwe or "").lower()
    raw = "|".join([title, asset, endpoint, port, cwe, (finding.protocol or "").lower()])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def dedupe_findings(findings: list[Finding]) -> list[Finding]:
    grouped: dict[str, Finding] = {}
    for finding in findings:
        fingerprint = fingerprint_finding(finding)
        finding.dedupe_fingerprint = fingerprint
        existing = grouped.get(fingerprint)
        if not existing:
            grouped[fingerprint] = finding
            continue
        grouped[fingerprint] = merge_findings(existing, finding)
    return list(grouped.values())


def merge_findings(left: Finding, right: Finding) -> Finding:
    updated = left.model_copy(deep=True)
    updated.severity = pick_higher_severity(left.severity, right.severity)
    updated.confidence = (
        left.confidence
        if CONFIDENCE_ORDER[left.confidence] >= CONFIDENCE_ORDER[right.confidence]
        else right.confidence
    )
    updated.evidence = _merge_unique(left.evidence, right.evidence)
    updated.references = _merge_unique(left.references, right.references)
    updated.reproduction_steps_safe = _merge_unique(
        left.reproduction_steps_safe,
        right.reproduction_steps_safe,
    )
    updated.tags = _merge_unique(left.tags, right.tags)
    updated.merged_from = _merge_unique(left.merged_from + [left.id], right.merged_from + [right.id])
    updated.analysis_rationale = _merge_optional_text(left.analysis_rationale, right.analysis_rationale)
    updated.false_positive_notes = _merge_optional_text(
        left.false_positive_notes,
        right.false_positive_notes,
    )
    updated.updated_at = utc_now()
    return updated


def _merge_unique(left: list[str], right: list[str]) -> list[str]:
    merged: list[str] = []
    for item in [*left, *right]:
        stripped = item.strip()
        if stripped and stripped not in merged:
            merged.append(stripped)
    return merged


def _merge_optional_text(left: str | None, right: str | None) -> str | None:
    candidates = [value.strip() for value in (left, right) if value and value.strip()]
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]
    return "\n\n".join(dict.fromkeys(candidates))
