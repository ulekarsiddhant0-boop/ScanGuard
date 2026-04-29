"""Project and path safety helpers."""

from __future__ import annotations

import os
from pathlib import Path

from scanguard.constants import (
    AUDIT_LOG_NAME,
    CONFIG_FILE_NAME,
    DB_FILE_NAME,
    EVIDENCE_DIR_NAME,
    GROQ_SYSTEM_PROMPT_FILE_NAME,
    PROJECT_DIR_NAME,
    PROMPTS_DIR_NAME,
    REPORTS_DIR_NAME,
    REPORT_PROMPT_FILE_NAME,
    SYSTEM_PROMPT_FILE_NAME,
)
from scanguard.exceptions import ConfigError, SafetyError
from scanguard.utils.validation import validate_project_name


def sanitize_filename(value: str) -> str:
    """Make a user-supplied filename safe for local evidence storage."""

    allowed = "".join(char if char.isalnum() or char in "._-" else "_" for char in value)
    return allowed.strip("._") or "evidence.txt"


def safe_resolve(base: Path, candidate: Path) -> Path:
    """Resolve a path and ensure it remains inside a base directory."""

    base_resolved = base.resolve()
    target_resolved = candidate.resolve(strict=False)
    try:
        target_resolved.relative_to(base_resolved)
    except ValueError as exc:
        raise SafetyError(f"Unsafe path blocked: {candidate}") from exc
    return target_resolved


def create_project_structure(parent_dir: Path, project_name: str) -> Path:
    """Create the requested ScanGuard project directory structure."""

    validated_name = validate_project_name(project_name)
    project_root = parent_dir / validated_name
    meta_dir = project_root / PROJECT_DIR_NAME
    prompts_dir = meta_dir / PROMPTS_DIR_NAME
    evidence_dir = meta_dir / EVIDENCE_DIR_NAME
    reports_dir = meta_dir / REPORTS_DIR_NAME

    project_root.mkdir(parents=True, exist_ok=False)
    meta_dir.mkdir()
    prompts_dir.mkdir()
    evidence_dir.mkdir()
    reports_dir.mkdir()
    (meta_dir / CONFIG_FILE_NAME).touch()
    (meta_dir / DB_FILE_NAME).touch()
    (meta_dir / AUDIT_LOG_NAME).touch()
    (prompts_dir / SYSTEM_PROMPT_FILE_NAME).touch()
    (prompts_dir / REPORT_PROMPT_FILE_NAME).touch()
    (prompts_dir / GROQ_SYSTEM_PROMPT_FILE_NAME).touch()
    return project_root


def find_project_root(start: Path | None = None) -> Path:
    """Locate the ScanGuard project root from the current or supplied path."""

    current = (start or Path.cwd()).resolve()
    if current.is_file():
        current = current.parent

    for candidate in (current, *current.parents):
        if (candidate / PROJECT_DIR_NAME).is_dir():
            return candidate
    raise ConfigError(
        "No ScanGuard project found. Run `scanguard init <project_name>` first or change into a project directory."
    )


def ensure_project_layout(project_root: Path) -> None:
    """Validate the expected ScanGuard project directory structure."""

    meta_dir = project_root / PROJECT_DIR_NAME
    expected_paths = [
        meta_dir / CONFIG_FILE_NAME,
        meta_dir / DB_FILE_NAME,
        meta_dir / AUDIT_LOG_NAME,
        meta_dir / PROMPTS_DIR_NAME / SYSTEM_PROMPT_FILE_NAME,
        meta_dir / PROMPTS_DIR_NAME / REPORT_PROMPT_FILE_NAME,
        meta_dir / EVIDENCE_DIR_NAME,
        meta_dir / REPORTS_DIR_NAME,
    ]
    missing = [str(path) for path in expected_paths if not path.exists()]
    if missing:
        raise ConfigError(f"Project structure is incomplete. Missing: {', '.join(missing)}")


def project_meta_dir(project_root: Path) -> Path:
    return project_root / PROJECT_DIR_NAME


def config_path(project_root: Path) -> Path:
    return project_meta_dir(project_root) / CONFIG_FILE_NAME


def database_path(project_root: Path) -> Path:
    return project_meta_dir(project_root) / DB_FILE_NAME


def audit_log_path(project_root: Path) -> Path:
    return project_meta_dir(project_root) / AUDIT_LOG_NAME


def prompts_dir(project_root: Path) -> Path:
    return project_meta_dir(project_root) / PROMPTS_DIR_NAME


def evidence_dir(project_root: Path) -> Path:
    return project_meta_dir(project_root) / EVIDENCE_DIR_NAME


def reports_dir(project_root: Path) -> Path:
    return project_meta_dir(project_root) / REPORTS_DIR_NAME


def system_prompt_path(project_root: Path) -> Path:
    return prompts_dir(project_root) / SYSTEM_PROMPT_FILE_NAME


def report_prompt_path(project_root: Path) -> Path:
    return prompts_dir(project_root) / REPORT_PROMPT_FILE_NAME


def groq_system_prompt_path(project_root: Path) -> Path:
    return prompts_dir(project_root) / GROQ_SYSTEM_PROMPT_FILE_NAME


def ensure_safe_project_path(project_root: Path, candidate: Path) -> Path:
    """Keep a path strictly inside a project root."""

    return safe_resolve(project_root, candidate)


def resolve_report_output(project_root: Path, output: str | None) -> Path:
    """Resolve and validate a report output path."""

    if not output:
        return reports_dir(project_root)

    raw_path = Path(output)
    base = Path.cwd() if not raw_path.is_absolute() else Path(os.sep)
    candidate = raw_path if raw_path.is_absolute() else (base / raw_path)

    if raw_path.is_absolute():
        return safe_resolve(project_root, raw_path)

    cwd_resolved = Path.cwd().resolve()
    if project_root.resolve() == cwd_resolved or project_root.resolve() in cwd_resolved.parents:
        return safe_resolve(project_root, cwd_resolved / raw_path)
    return safe_resolve(project_root, project_root / raw_path)
