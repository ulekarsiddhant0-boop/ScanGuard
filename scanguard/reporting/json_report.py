"""JSON report generation."""

from __future__ import annotations

import json

from scanguard.models import ReportPayload


def render_json_report(payload: ReportPayload) -> str:
    """Serialize a report payload to formatted JSON."""

    data = payload.model_dump(mode="json")
    report = {
        "project_metadata": {
            "project_name": data["metadata"]["project_name"],
        },
        "findings": data["findings"],
        "imported_files": data["metadata"]["imported_files"],
        "generated_at": data["metadata"]["generated_at"],
        "report_version": data["metadata"]["report_version"],
        "executive_summary": data["executive_summary"],
        "scope": data["scope"],
        "methodology": data["methodology"],
        "risk_rating_methodology": data["risk_rating_methodology"],
        "prioritized_fix_roadmap": data["prioritized_fix_roadmap"],
        "prioritized_fix_roadmap_summary": data["prioritized_fix_roadmap_summary"],
    }
    return json.dumps(report, indent=2, sort_keys=False)
