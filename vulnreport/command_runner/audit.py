from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vulnreport.ai.safety import mask_secret


class AuditLogger:
    def __init__(self, audit_log_path: Path) -> None:
        self.audit_log_path = audit_log_path
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, event_type: str, payload: dict[str, Any]) -> None:
        sanitized = {key: _sanitize_value(value) for key, value in payload.items()}
        record = {"event_type": event_type, **sanitized}
        with self.audit_log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True, default=str) + "\n")


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, str):
        for env_name in ("GEMINI_API_KEY", "GROQ_API_KEY", "ANTHROPIC_API_KEY", "OLLAMA_BASE_URL"):
            if env_name in value:
                return value.replace(env_name, mask_secret(env_name))
        return value
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    if isinstance(value, dict):
        return {key: _sanitize_value(item) for key, item in value.items()}
    return value

