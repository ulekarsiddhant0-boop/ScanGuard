from __future__ import annotations

from pathlib import Path

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import PageBreak, Paragraph, Preformatted, SimpleDocTemplate, Spacer

from vulnreport.models import ReportPayload


class PdfReportRenderer:
    def render(self, report: ReportPayload, output_path: Path) -> None:
        styles = getSampleStyleSheet()
        heading = styles["Heading2"]
        body = styles["BodyText"]
        mono = ParagraphStyle("Mono", parent=body, fontName="Courier", fontSize=8, leading=10)

        story = [
            Paragraph(f"vulnreport-ai Report: {report.metadata.project}", styles["Title"]),
            Spacer(1, 4 * mm),
            Paragraph("Executive Summary", heading),
            Paragraph(report.sections.executive_summary, body),
            Spacer(1, 3 * mm),
            Paragraph("Scope", heading),
            Paragraph(report.sections.scope, body),
            Spacer(1, 3 * mm),
            Paragraph("Methodology", heading),
            Paragraph(report.sections.methodology, body),
            Spacer(1, 3 * mm),
            Paragraph("Risk Rating Methodology", heading),
            Paragraph(report.sections.risk_rating_methodology, body),
            Spacer(1, 3 * mm),
            Paragraph("Prioritized Fix Roadmap", heading),
            Paragraph(report.sections.prioritized_fix_roadmap, body),
            PageBreak(),
        ]

        for finding in report.findings:
            story.extend(
                [
                    Paragraph(finding.title, heading),
                    Paragraph(
                        (
                            f"Severity: {finding.severity.value} | Confidence: {finding.confidence.value} | "
                            f"Asset: {finding.affected_asset}"
                        ),
                        body,
                    ),
                    Paragraph(f"Business Impact: {finding.business_impact}", body),
                    Paragraph(f"Technical Impact: {finding.technical_impact}", body),
                    Paragraph(f"Remediation: {finding.remediation}", body),
                    Paragraph("Evidence", body),
                    Preformatted("\n".join(finding.evidence), mono),
                    Spacer(1, 3 * mm),
                ]
            )

        doc = SimpleDocTemplate(str(output_path), pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm)
        doc.build(story)

