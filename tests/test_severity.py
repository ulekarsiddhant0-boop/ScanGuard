from scanguard.analysis.severity import apply_severity_rules
from scanguard.models import ConfidenceLevel, Finding, SeverityLevel


def build_finding(title: str, description: str, severity: SeverityLevel = SeverityLevel.INFO) -> Finding:
    return Finding(
        id=title,
        title=title,
        description=description,
        affected_asset="college-site.example",
        evidence=[description],
        scanner_source="unit",
        raw_source_file="unit.txt",
        confidence=ConfidenceLevel.POSSIBLE,
        severity=severity,
    )


def test_severity_maps_high_risk_services_correctly() -> None:
    finding = build_finding("Telnet Service Exposed", "Telnet service exposed on port 23")

    updated = apply_severity_rules(finding)

    assert updated.severity is SeverityLevel.HIGH


def test_severity_does_not_overrate_informational_findings() -> None:
    finding = build_finding("Open Port 80/tcp", "Nmap reported an open port.", SeverityLevel.INFO)

    updated = apply_severity_rules(finding)

    assert updated.severity is SeverityLevel.INFO
