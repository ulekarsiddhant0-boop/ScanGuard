from __future__ import annotations

import json
import os
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from vulnreport.models import ProjectConfigModel

STATE_DIRNAME = ".vulnreport"
DEFAULT_SYSTEM_PROMPT = """You are an internal defensive security reporting assistant.

Your role is to help authorized security testers convert trusted scan outputs into accurate,
professional, evidence-based vulnerability reports. Never invent findings, impact, or exploitation
details. If evidence is incomplete, explicitly say that manual verification is required.
"""

DEFAULT_REPORT_PROMPT = """Write concise, professional report prose suitable for a client-facing
web vulnerability assessment report. Use plain language, tie claims to evidence, and keep the
tone neutral and factual.
"""


@dataclass(slots=True)
class ProjectPaths:
    root: Path
    state_dir: Path
    config_file: Path
    db_file: Path
    audit_log: Path
    app_log: Path
    prompts_dir: Path
    system_prompt_file: Path
    report_prompt_file: Path
    command_logs_dir: Path


def project_paths(root: Path | None = None) -> ProjectPaths:
    resolved_root = (root or Path.cwd()).resolve()
    state_dir = resolved_root / STATE_DIRNAME
    prompts_dir = state_dir / "prompts"
    return ProjectPaths(
        root=resolved_root,
        state_dir=state_dir,
        config_file=state_dir / "config.toml",
        db_file=state_dir / "findings.sqlite",
        audit_log=state_dir / "audit.log",
        app_log=state_dir / "vulnreport.log",
        prompts_dir=prompts_dir,
        system_prompt_file=prompts_dir / "system.md",
        report_prompt_file=prompts_dir / "report.md",
        command_logs_dir=state_dir / "command_logs",
    )


def ensure_project_dirs(paths: ProjectPaths) -> None:
    paths.state_dir.mkdir(parents=True, exist_ok=True)
    paths.prompts_dir.mkdir(parents=True, exist_ok=True)
    paths.command_logs_dir.mkdir(parents=True, exist_ok=True)


def default_config() -> ProjectConfigModel:
    return ProjectConfigModel()


def initialize_project_files(paths: ProjectPaths) -> None:
    ensure_project_dirs(paths)
    if not paths.config_file.exists():
        save_config(default_config(), paths)
    if not paths.system_prompt_file.exists():
        paths.system_prompt_file.write_text(DEFAULT_SYSTEM_PROMPT, encoding="utf-8")
    if not paths.report_prompt_file.exists():
        paths.report_prompt_file.write_text(DEFAULT_REPORT_PROMPT, encoding="utf-8")
    if not paths.audit_log.exists():
        paths.audit_log.write_text("", encoding="utf-8")


def load_config(paths: ProjectPaths) -> ProjectConfigModel:
    load_dotenv()
    if not paths.config_file.exists():
        return default_config()
    data = tomllib.loads(paths.config_file.read_text(encoding="utf-8"))
    return ProjectConfigModel.model_validate(data)


def save_config(config: ProjectConfigModel, paths: ProjectPaths) -> None:
    ensure_project_dirs(paths)
    paths.config_file.write_text(_dump_toml(config), encoding="utf-8")


def set_config_value(config: ProjectConfigModel, key: str, value: str) -> ProjectConfigModel:
    updates: dict[str, Any] = config.model_dump(mode="python")
    if key == "provider":
        updates["provider"] = value
    elif key == "model":
        updates["model"] = value
    elif key == "offline_mode":
        updates["offline_mode"] = value.lower() in {"1", "true", "yes", "on"}
    elif key == "active_project":
        updates["active_project"] = value
    else:
        raise KeyError(f"Unsupported config key: {key}")
    return ProjectConfigModel.model_validate(updates)


def editor_command() -> str:
    return os.environ.get("EDITOR") or "nano"


def ensure_within_project(root: Path, candidate: Path) -> Path:
    resolved_root = root.resolve()
    resolved_candidate = candidate.resolve()
    if resolved_candidate == resolved_root or resolved_root in resolved_candidate.parents:
        return resolved_candidate
    raise ValueError(f"Path escapes project directory: {candidate}")


def safe_project_path(paths: ProjectPaths, candidate: str | Path) -> Path:
    raw = Path(candidate)
    absolute = raw if raw.is_absolute() else (paths.root / raw)
    return ensure_within_project(paths.root, absolute)


def sha256_file(path: Path) -> str:
    import hashlib

    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _toml_quote(value: str) -> str:
    return json.dumps(value)


def _dump_toml(config: ProjectConfigModel) -> str:
    lines = [
        f"provider = {_toml_quote(config.provider)}",
        f"model = {_toml_quote(config.model)}",
        f"offline_mode = {'true' if config.offline_mode else 'false'}",
        f"active_project = {_toml_quote(config.active_project)}",
        "",
        "[command_policy]",
        f"dry_run_by_default = {'true' if config.command_policy.dry_run_by_default else 'false'}",
        f"confirm_by_default = {'true' if config.command_policy.confirm_by_default else 'false'}",
        (
            "allow_nuclei_normal_templates = "
            f"{'true' if config.command_policy.allow_nuclei_normal_templates else 'false'}"
        ),
    ]
    for target in config.authorized_targets:
        lines.extend(
            [
                "",
                "[[authorized_targets]]",
                f"target = {_toml_quote(target.target)}",
                f"authorized = {'true' if target.authorized else 'false'}",
                f"accepted_at = {_toml_quote(target.accepted_at.isoformat())}",
            ]
        )
    return "\n".join(lines) + "\n"

