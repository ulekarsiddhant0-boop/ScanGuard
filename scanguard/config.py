"""Project configuration management."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

from scanguard.constants import DEFAULT_MODEL, DEFAULT_PROVIDER
from scanguard.exceptions import ConfigError
from scanguard.models import ProjectConfig, utc_now
from scanguard.storage.repository import Repository
from scanguard.utils.paths import config_path


def _toml_string(value: str) -> str:
    return json.dumps(value)


class ConfigManager:
    """Read and write ScanGuard project configuration."""

    def __init__(self, project_root: Path, repository: Repository) -> None:
        self.project_root = project_root
        self.repository = repository
        self.path = config_path(project_root)

    def create_default(self, project_name: str) -> ProjectConfig:
        config = ProjectConfig(
            project_name=project_name,
            provider=DEFAULT_PROVIDER,
            model=DEFAULT_MODEL,
        )
        self.save(config)
        return config

    def load(self) -> ProjectConfig:
        if self.path.exists() and self.path.read_text(encoding="utf-8").strip():
            with self.path.open("rb") as handle:
                data = tomllib.load(handle)
            try:
                return ProjectConfig.model_validate(data)
            except Exception as exc:  # pragma: no cover - Pydantic message is surfaced.
                raise ConfigError("Project config.toml is invalid.") from exc

        config = self.repository.load_config()
        if config is None:
            raise ConfigError("Project configuration is missing.")
        self.save(config)
        return config

    def save(self, config: ProjectConfig) -> None:
        self.path.write_text(self._serialize(config), encoding="utf-8")
        self.repository.save_config(config)

    def set_value(self, key: str, value: str) -> ProjectConfig:
        config = self.load()
        if key not in {"provider", "model"}:
            raise ConfigError(f"Unsupported config key: {key}")
        updated = config.model_copy(update={key: value, "updated_at": utc_now()})
        self.save(updated)
        return updated

    @staticmethod
    def _serialize(config: ProjectConfig) -> str:
        return "\n".join(
            [
                f"project_name = {_toml_string(config.project_name)}",
                f"provider = {_toml_string(config.provider)}",
                f"model = {_toml_string(config.model)}",
                f"created_at = {_toml_string(config.created_at.isoformat())}",
                f"updated_at = {_toml_string(config.updated_at.isoformat())}",
                "",
            ]
        )
