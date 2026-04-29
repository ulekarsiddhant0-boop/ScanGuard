from __future__ import annotations

import subprocess

from vulnreport.ai.safety import detect_prompt_injection
from vulnreport.config import (
    DEFAULT_REPORT_PROMPT,
    DEFAULT_SYSTEM_PROMPT,
    ProjectPaths,
    editor_command,
    initialize_project_files,
)


class PromptManager:
    def __init__(self, paths: ProjectPaths) -> None:
        self.paths = paths
        initialize_project_files(paths)

    def load_system_prompt(self) -> str:
        return self.paths.system_prompt_file.read_text(encoding="utf-8")

    def load_report_prompt(self) -> str:
        return self.paths.report_prompt_file.read_text(encoding="utf-8")

    def show_system_prompt(self) -> str:
        return self.load_system_prompt()

    def reset_system_prompt(self) -> None:
        self.paths.system_prompt_file.write_text(DEFAULT_SYSTEM_PROMPT, encoding="utf-8")

    def reset_report_prompt(self) -> None:
        self.paths.report_prompt_file.write_text(DEFAULT_REPORT_PROMPT, encoding="utf-8")

    def validate(self) -> list[str]:
        errors: list[str] = []
        system_prompt = self.load_system_prompt()
        report_prompt = self.load_report_prompt()
        if not system_prompt.strip():
            errors.append("System prompt is empty.")
        if not report_prompt.strip():
            errors.append("Report prompt is empty.")
        if detect_prompt_injection(system_prompt):
            errors.append("System prompt contains instruction-override language and should be reviewed.")
        return errors

    def edit_system_prompt(self) -> int:
        editor = editor_command()
        result = subprocess.run(
            [editor, str(self.paths.system_prompt_file)],
            shell=False,
            check=False,
        )
        return result.returncode

