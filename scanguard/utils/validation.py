"""Validation helpers."""

from __future__ import annotations

import re
from pathlib import Path

from scanguard.exceptions import ConfigError

PROJECT_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9._-]+$")


def validate_project_name(name: str) -> str:
    """Validate a project name used to create a working directory."""

    candidate = name.strip()
    if not candidate:
        raise ConfigError("Project name cannot be empty.")
    if not PROJECT_NAME_PATTERN.match(candidate):
        raise ConfigError(
            "Project name may contain only letters, numbers, dots, underscores, and hyphens."
        )
    return candidate


def ensure_file_exists(path: Path) -> Path:
    """Ensure a user-supplied file exists."""

    if not path.exists() or not path.is_file():
        raise ConfigError(f"File not found: {path}")
    return path
