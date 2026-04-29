"""Confidence assignment helpers."""

from __future__ import annotations

from scanguard.models import ConfidenceLevel, Finding, SeverityLevel

CONFIDENCE_ORDER = {
    ConfidenceLevel.INFORMATIONAL: 0,
    ConfidenceLevel.NEEDS_MANUAL_VERIFICATION: 1,
    ConfidenceLevel.POSSIBLE: 2,
    ConfidenceLevel.LIKELY: 3,
    ConfidenceLevel.CONFIRMED: 4,
}

SOURCE_RELIABILITY = {
    "nmap": 2,
    "nuclei": 2,
    "nikto": 1,
    "headers": 1,
}


def assign_confidence(finding: Finding) -> Finding:
    """Set a deterministic confidence score for a finding."""

    text = " ".join([finding.title.lower(), finding.description.lower()])
    sources = [source.strip().lower() for source in finding.scanner_source.split(",") if source.strip()]
    primary_source = sources[0] if sources else ""

    if finding.severity is SeverityLevel.INFO and primary_source == "nmap":
        derived = ConfidenceLevel.CONFIRMED
    elif (
        primary_source == "headers"
        and "strict-transport-security" in text
        and finding.severity is SeverityLevel.LOW
    ):
        derived = ConfidenceLevel.NEEDS_MANUAL_VERIFICATION
    elif primary_source == "nuclei" and finding.severity in {
        SeverityLevel.HIGH,
        SeverityLevel.CRITICAL,
    }:
        derived = ConfidenceLevel.CONFIRMED
    elif primary_source in {"nmap", "headers"} and finding.evidence:
        derived = ConfidenceLevel.CONFIRMED
    elif finding.severity is SeverityLevel.INFO:
        derived = ConfidenceLevel.INFORMATIONAL
    elif finding.evidence:
        derived = ConfidenceLevel.LIKELY
    else:
        derived = ConfidenceLevel.POSSIBLE

    if len(sources) >= 2:
        reliability_score = sum(SOURCE_RELIABILITY.get(source, 1) for source in set(sources))
        if reliability_score >= 4:
            derived = ConfidenceLevel.CONFIRMED
        elif reliability_score >= 3 and CONFIDENCE_ORDER[derived] < CONFIDENCE_ORDER[ConfidenceLevel.LIKELY]:
            derived = ConfidenceLevel.LIKELY

    confidence = max((finding.confidence, derived), key=lambda value: CONFIDENCE_ORDER[value])
    return finding.model_copy(update={"confidence": confidence})


def merge_confidence(findings: list[Finding]) -> ConfidenceLevel:
    """Increase confidence when multiple tools corroborate a finding."""

    if not findings:
        return ConfidenceLevel.INFORMATIONAL

    current = max(findings, key=lambda item: CONFIDENCE_ORDER[item.confidence]).confidence
    sources = {
        source.strip().lower()
        for finding in findings
        for source in finding.scanner_source.split(",")
        if source.strip()
    }
    reliability_score = sum(SOURCE_RELIABILITY.get(source, 1) for source in sources)

    if reliability_score >= 4:
        return ConfidenceLevel.CONFIRMED
    if reliability_score >= 3 and current is ConfidenceLevel.LIKELY:
        return ConfidenceLevel.CONFIRMED
    if reliability_score >= 3 and current in {
        ConfidenceLevel.POSSIBLE,
        ConfidenceLevel.NEEDS_MANUAL_VERIFICATION,
    }:
        return ConfidenceLevel.LIKELY
    return current
