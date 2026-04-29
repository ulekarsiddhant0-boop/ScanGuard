"""Finding deduplication."""

from __future__ import annotations

from collections import defaultdict
from urllib.parse import urlparse

from scanguard.analysis.confidence import merge_confidence
from scanguard.analysis.severity import highest_severity
from scanguard.models import Finding, utc_now
from scanguard.utils.hashing import stable_identifier

TITLE_SYNONYMS = {
    "no x-frame-options header": "Missing X-Frame-Options Header",
    "missing x-frame-options": "Missing X-Frame-Options Header",
    "clickjacking protection missing": "Missing X-Frame-Options Header",
    "no content-security-policy header": "Missing Content-Security-Policy Header",
    "missing content-security-policy": "Missing Content-Security-Policy Header",
    "missing strict-transport-security": "Missing Strict-Transport-Security Header",
    "missing hsts": "Missing Strict-Transport-Security Header",
    "server header disclosure": "Server Banner Disclosure",
    "server version exposed": "Server Banner Disclosure",
    "x-powered-by exposed": "X-Powered-By Disclosure",
}


def canonicalize_title(title: str) -> str:
    """Normalize common wording variants to a single canonical title."""

    lowered = title.strip().lower()
    if lowered in TITLE_SYNONYMS:
        return TITLE_SYNONYMS[lowered]
    if "x-frame-options" in lowered:
        return "Missing X-Frame-Options Header"
    if "content-security-policy" in lowered:
        return "Missing Content-Security-Policy Header"
    if "strict-transport-security" in lowered or "hsts" in lowered:
        return "Missing Strict-Transport-Security Header"
    if "server banner" in lowered or "server header" in lowered:
        return "Server Banner Disclosure"
    if "x-powered-by" in lowered:
        return "X-Powered-By Disclosure"
    return title.strip()


def _group_key(finding: Finding) -> tuple[str, str, str, int | None, str, str]:
    return (
        canonicalize_title(finding.title).lower(),
        _normalize_asset(finding.affected_asset),
        _normalize_endpoint(finding.affected_endpoint),
        finding.affected_port,
        (finding.cwe or "").lower(),
        (finding.owasp_category or "").lower(),
    )


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Merge likely duplicate findings across tools and imports."""

    grouped: dict[tuple[str, str, str, int | None, str, str], list[Finding]] = defaultdict(list)
    for finding in findings:
        grouped[_group_key(finding)].append(finding)

    merged_findings: list[Finding] = []
    for group in grouped.values():
        if len(group) == 1:
            merged_findings.append(group[0].model_copy(update={"title": canonicalize_title(group[0].title)}))
            continue

        evidence = _unique(item for finding in group for item in finding.evidence)
        references = _unique(item for finding in group for item in finding.references)
        sources = _unique(
            source.strip()
            for finding in group
            for source in finding.scanner_source.split(",")
            if source.strip()
        )
        raw_files = _unique(finding.raw_source_file for finding in group)
        description = max((finding.description for finding in group if finding.description), key=len)
        technical_impact = _longest_value(group, "technical_impact")
        business_impact = _longest_value(group, "business_impact")
        remediation = _longest_value(group, "remediation")
        safe_reproduction_summary = _longest_value(group, "safe_reproduction_summary")
        false_positive_notes = _longest_value(group, "false_positive_notes")
        cwe = next((finding.cwe for finding in group if finding.cwe), None)
        owasp_category = next((finding.owasp_category for finding in group if finding.owasp_category), None)
        cvss_score = max((finding.cvss_score for finding in group if finding.cvss_score is not None), default=None)
        merged_title = canonicalize_title(group[0].title)
        merged_id = stable_identifier(
            merged_title,
            group[0].affected_asset or "",
            group[0].affected_endpoint or "",
            str(group[0].affected_port or ""),
            cwe or "",
            owasp_category or "",
        )

        merged_findings.append(
            Finding(
                id=merged_id,
                title=merged_title,
                description=description,
                affected_asset=group[0].affected_asset,
                affected_endpoint=group[0].affected_endpoint,
                affected_port=group[0].affected_port,
                protocol=group[0].protocol,
                evidence=evidence
                + [f"Corroborating scanner sources: {', '.join(sources)}"],
                scanner_source=",".join(sources),
                raw_source_file=",".join(raw_files),
                confidence=merge_confidence(group),
                severity=highest_severity(*(finding.severity for finding in group)),
                cvss_score=cvss_score,
                cwe=cwe,
                owasp_category=owasp_category,
                business_impact=business_impact,
                technical_impact=technical_impact,
                safe_reproduction_summary=safe_reproduction_summary,
                remediation=remediation,
                references=references,
                false_positive_notes=false_positive_notes,
                created_at=min(finding.created_at for finding in group),
                updated_at=utc_now(),
            )
        )

    return sorted(merged_findings, key=lambda finding: finding.title.lower())


def _unique(values: list[str] | tuple[str, ...] | object) -> list[str]:
    unique_values: list[str] = []
    for value in values:
        if value and value not in unique_values:
            unique_values.append(value)
    return unique_values


def _longest_value(findings: list[Finding], attribute: str) -> str | None:
    values = [getattr(finding, attribute) for finding in findings if getattr(finding, attribute)]
    return max(values, key=len) if values else None


def _normalize_asset(asset: str | None) -> str:
    if not asset:
        return ""
    candidate = asset.strip().lower().rstrip("/")
    if "://" in candidate:
        parsed = urlparse(candidate)
        return parsed.netloc or parsed.path
    return candidate


def _normalize_endpoint(endpoint: str | None) -> str:
    if not endpoint:
        return ""
    candidate = endpoint.strip()
    if "://" in candidate:
        parsed = urlparse(candidate)
        normalized = parsed.path or "/"
    else:
        normalized = candidate
    return normalized.rstrip(":").rstrip("/").lower() or "/"
