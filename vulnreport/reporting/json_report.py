from __future__ import annotations

from vulnreport.models import ReportPayload


def render_json_report(report: ReportPayload) -> str:
    return report.model_dump_json(indent=2)

