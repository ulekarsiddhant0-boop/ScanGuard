"""Prompt file management."""

from __future__ import annotations

from pathlib import Path

import typer

from scanguard.constants import (
    DEFAULT_GROQ_SYSTEM_PROMPT,
    DEFAULT_REPORT_PROMPT,
)
from scanguard.exceptions import ConfigError
from scanguard.utils.paths import groq_system_prompt_path, report_prompt_path, system_prompt_path


class PromptManager:
    """Manage project prompts."""

    def __init__(self, project_root: Path) -> None:
        self.project_root = project_root
        self.report_path = report_prompt_path(project_root)
        self.system_path = system_prompt_path(project_root)
        self.groq_system_path = groq_system_prompt_path(project_root)

    def initialize(self) -> None:
        self.system_path.write_text("ScanGuard system prompt.\n", encoding="utf-8")
        self.report_path.write_text(DEFAULT_REPORT_PROMPT, encoding="utf-8")
        self.groq_system_path.write_text(DEFAULT_GROQ_SYSTEM_PROMPT, encoding="utf-8")

    def ensure_optional_prompts(self) -> None:
        if not self.groq_system_path.exists() or not self.groq_system_path.read_text(
            encoding="utf-8"
        ).strip():
            self.groq_system_path.write_text(DEFAULT_GROQ_SYSTEM_PROMPT, encoding="utf-8")

    def load_report_prompt(self) -> str:
        if not self.report_path.exists():
            raise ConfigError("Editable report prompt is missing from the project.")
        return self.report_path.read_text(encoding="utf-8")

    def load_system_prompt(self) -> str:
        if not self.system_path.exists():
            raise ConfigError("System prompt file is missing from the project.")
        return self.system_path.read_text(encoding="utf-8")

    def load_groq_system_prompt(self) -> str:
        self.ensure_optional_prompts()
        return self.groq_system_path.read_text(encoding="utf-8")

    def save_report_prompt(self, text: str) -> None:
        self.report_path.write_text(text.strip() + "\n", encoding="utf-8")

    def save_groq_system_prompt(self, text: str) -> None:
        self.groq_system_path.write_text(text.strip() + "\n", encoding="utf-8")

    def edit_report_prompt(self) -> str | None:
        updated = typer.edit(self.load_report_prompt())
        if updated is None:
            return None
        self.save_report_prompt(updated)
        return updated

    def edit_groq_system_prompt(self) -> str | None:
        updated = typer.edit(self.load_groq_system_prompt())
        if updated is None:
            return None
        self.save_groq_system_prompt(updated)
        return updated

    def reset_report_prompt(self) -> None:
        self.report_path.write_text(DEFAULT_REPORT_PROMPT, encoding="utf-8")

    def reset_groq_system_prompt(self) -> None:
        self.groq_system_path.write_text(DEFAULT_GROQ_SYSTEM_PROMPT, encoding="utf-8")

    def validate_current_prompt(self) -> None:
        """No-op — prompts are accepted without restriction."""

    def describe_style(self) -> str:
        return "custom" if self.load_report_prompt().strip() != DEFAULT_REPORT_PROMPT.strip() else "default"
