from scanguard.analysis.dedupe import deduplicate_findings
from scanguard.models import ConfidenceLevel, Finding, SeverityLevel


def build_header_finding(title: str, evidence: str, source: str) -> Finding:
    return Finding(
        id=f"{source}-{title}",
        title=title,
        description=title,
        affected_asset="https://college-site.example",
        evidence=[evidence],
        scanner_source=source,
        raw_source_file=f"{source}.txt",
        confidence=ConfidenceLevel.LIKELY,
        severity=SeverityLevel.LOW,
    )


def test_dedupe_merges_duplicate_security_header_findings() -> None:
    findings = [
        build_header_finding("Missing X-Frame-Options Header", "Header missing", "nuclei"),
        build_header_finding("Clickjacking protection missing", "No XFO header", "nikto"),
    ]

    merged = deduplicate_findings(findings)

    assert len(merged) == 1
    assert merged[0].title == "Missing X-Frame-Options Header"


def test_dedupe_keeps_evidence_from_both_sources() -> None:
    findings = [
        build_header_finding("Missing X-Frame-Options Header", "Header missing", "nuclei"),
        build_header_finding("No X-Frame-Options Header", "Nikto corroboration", "nikto"),
    ]

    merged = deduplicate_findings(findings)

    assert "Header missing" in merged[0].evidence
    assert "Nikto corroboration" in merged[0].evidence
    assert "nuclei" in merged[0].scanner_source
    assert "nikto" in merged[0].scanner_source


def test_dedupe_normalizes_assets_and_endpoints() -> None:
    findings = [
        Finding(
            id="nuclei-login",
            title="Missing X-Frame-Options Header",
            description="Header missing.",
            affected_asset="https://college-site.example",
            affected_endpoint="https://college-site.example/login",
            evidence=["Nuclei evidence"],
            scanner_source="nuclei",
            raw_source_file="nuclei.jsonl",
            confidence=ConfidenceLevel.LIKELY,
            severity=SeverityLevel.LOW,
        ),
        Finding(
            id="nikto-login",
            title="Clickjacking protection missing",
            description="Header missing.",
            affected_asset="college-site.example",
            affected_endpoint="/login:",
            evidence=["Nikto evidence"],
            scanner_source="nikto",
            raw_source_file="nikto.txt",
            confidence=ConfidenceLevel.LIKELY,
            severity=SeverityLevel.LOW,
        ),
    ]

    merged = deduplicate_findings(findings)

    assert len(merged) == 1
    assert merged[0].confidence is ConfidenceLevel.CONFIRMED
