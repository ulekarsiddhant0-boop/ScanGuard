import json

from scanguard.models import ConfidenceLevel, Finding, ImportedFile, SeverityLevel
from scanguard.reporting.json_report import render_json_report
from scanguard.reporting.markdown_report import build_report_payload, render_markdown_report


def test_reporting_creates_markdown_report() -> None:
    finding = Finding(
        id="finding-1",
        title="Missing X-Frame-Options Header",
        description="The header is absent.",
        affected_asset="https://college-site.example",
        evidence=["Header not present"],
        scanner_source="headers",
        raw_source_file="headers.txt",
        confidence=ConfidenceLevel.LIKELY,
        severity=SeverityLevel.LOW,
        remediation="Set X-Frame-Options to SAMEORIGIN or DENY.",
    )
    imported_file = ImportedFile(
        id="import-1",
        path="examples/scans/sample_headers.txt",
        parser_type="headers",
        sha256="abc123",
        finding_count=1,
    )

    payload = build_report_payload("college-site", [finding], [imported_file])
    markdown = render_markdown_report(payload)

    assert "# Vulnerability Assessment Report" in markdown
    assert "Missing X-Frame-Options Header" in markdown
    assert "Set X-Frame-Options to SAMEORIGIN or DENY." in markdown


def test_reporting_creates_json_report() -> None:
    finding = Finding(
        id="finding-1",
        title="Server Banner Disclosure",
        description="The Server header exposes the web server version.",
        affected_asset="https://college-site.example",
        evidence=["Server: nginx/1.24.0"],
        scanner_source="headers",
        raw_source_file="headers.txt",
        confidence=ConfidenceLevel.CONFIRMED,
        severity=SeverityLevel.LOW,
        remediation="Reduce banner verbosity.",
    )
    imported_file = ImportedFile(
        id="import-1",
        path="examples/scans/sample_headers.txt",
        parser_type="headers",
        sha256="abc123",
        finding_count=1,
    )

    payload = build_report_payload("college-site", [finding], [imported_file])
    report_json = render_json_report(payload)
    report = json.loads(report_json)

    assert report["project_metadata"]["project_name"] == "college-site"
    assert report["findings"][0]["title"] == "Server Banner Disclosure"
    assert report["findings"][0]["remediation"] == "Reduce banner verbosity."
