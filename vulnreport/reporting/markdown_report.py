from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from vulnreport.models import ReportPayload


class MarkdownReportRenderer:
    def __init__(self) -> None:
        template_dir = Path(__file__).resolve().parent / "templates"
        self.env = Environment(loader=FileSystemLoader(template_dir), autoescape=False)

    def render(self, report: ReportPayload) -> str:
        template = self.env.get_template("report.md.j2")
        return template.render(report=report)

