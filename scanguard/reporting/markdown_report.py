"""Markdown report generation."""

from __future__ import annotations

import importlib.resources
from collections import Counter

from jinja2 import Environment, FileSystemLoader

from scanguard.constants import DEFAULT_REPORT_TEMPLATE_NAME, REPORT_VERSION
from scanguard.models import Finding, ImportedFile, ReportMetadata, ReportPayload, SeverityLevel, utc_now
from scanguard.analysis.severity import SEVERITY_ORDER


def build_report_payload(
    project_name: str,
    findings: list[Finding],
    imported_files: list[ImportedFile],
) -> ReportPayload:
    """Construct report sections from analyzed findings."""

    ordered_findings = sorted(
        findings,
        key=lambda finding: (SEVERITY_ORDER[finding.severity], finding.title.lower()),
        reverse=True,
    )
    severity_counts = Counter(finding.severity.value for finding in ordered_findings)
    executive_summary = (
        f"ScanGuard analyzed {len(imported_files)} imported evidence files and produced "
        f"{len(ordered_findings)} normalized findings. Severity distribution: "
        + ", ".join(f"{label}={severity_counts.get(label, 0)}" for label in ("critical", "high", "medium", "low", "info"))
        + "."
    )
    scope = (
        "This report covers only the imported scan artifacts and HTTP evidence supplied to ScanGuard. "
        "No active scanning or automatic exploitation was performed by the tool."
    )
    methodology = (
        "Findings were imported from third-party scanner outputs, normalized, deduplicated, "
        "mapped to common weakness categories where possible, and enriched using deterministic "
        "safety-aware analysis rules."
    )
    tools_and_evidence = [
        f"{item.parser_type}: {item.path} (sha256: {item.sha256})"
        for item in imported_files
    ]
    risk_rating_methodology = (
        "Severity reflects exploitability and likely impact using deterministic ScanGuard rules. "
        "Confidence reflects how directly the imported evidence supports the reported condition."
    )
    prioritized_fix_roadmap = {
        "immediate": [finding.title for finding in ordered_findings if finding.severity in {SeverityLevel.CRITICAL, SeverityLevel.HIGH}],
        "short_term": [finding.title for finding in ordered_findings if finding.severity is SeverityLevel.MEDIUM],
        "long_term": [finding.title for finding in ordered_findings if finding.severity in {SeverityLevel.LOW, SeverityLevel.INFO}],
    }
    return ReportPayload(
        metadata=ReportMetadata(
            project_name=project_name,
            report_version=REPORT_VERSION,
            generated_at=utc_now(),
            imported_files=imported_files,
        ),
        findings=ordered_findings,
        executive_summary=executive_summary,
        scope=scope,
        methodology=methodology,
        tools_and_evidence=tools_and_evidence,
        risk_rating_methodology=risk_rating_methodology,
        prioritized_fix_roadmap=prioritized_fix_roadmap,
        prioritized_fix_roadmap_summary=None,
    )


def render_markdown_report(payload: ReportPayload) -> str:
    """Render the Markdown report from a Jinja template."""

    template_dir = importlib.resources.files("scanguard.reporting.templates")
    environment = Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=False,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = environment.get_template(DEFAULT_REPORT_TEMPLATE_NAME)
    return template.render(
        payload=payload,
        findings_summary=_build_findings_summary(payload.findings),
    )


def _build_findings_summary(findings: list[Finding]) -> list[dict[str, str]]:
    summary_rows: list[dict[str, str]] = []
    for finding in findings:
        summary_rows.append(
            {
                "id": finding.id,
                "severity": finding.severity.value,
                "title": finding.title,
                "asset": finding.affected_asset or "-",
                "confidence": finding.confidence.value,
            }
        )
    return summary_rows
