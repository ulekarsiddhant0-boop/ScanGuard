from __future__ import annotations

from pathlib import Path

import markdown
from jinja2 import Environment, FileSystemLoader

from vulnreport.models import ReportPayload


class HtmlReportRenderer:
    def __init__(self) -> None:
        template_dir = Path(__file__).resolve().parent / "templates"
        self.env = Environment(loader=FileSystemLoader(template_dir), autoescape=True)
        self.env.filters["md"] = lambda value: markdown.markdown(value or "")

    def render(self, report: ReportPayload) -> str:
        template = self.env.get_template("report.html.j2")
        return template.render(report=report)

