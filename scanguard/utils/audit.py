"""Audit logging helpers."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scanguard.models import AuditEvent
from scanguard.utils.hashing import stable_identifier

SECRET_KEYWORDS = ("key", "token", "secret", "password")


def _mask_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _mask_value_for_key(key, item) for key, item in value.items()}
    if isinstance(value, list):
        return [_mask_value(item) for item in value]
    return value


def _mask_value_for_key(key: str, value: Any) -> Any:
    if any(word in key.lower() for word in SECRET_KEYWORDS):
        if not value:
            return ""
        text = str(value)
        if len(text) <= 6:
            return "*" * len(text)
        return f"{text[:3]}***{text[-3:]}"
    return _mask_value(value)


def build_audit_event(action: str, details: dict[str, Any] | None = None) -> AuditEvent:
    """Create a structured audit event."""

    now = datetime.now(timezone.utc)
    payload = details or {}
    return AuditEvent(
        id=stable_identifier(action, now.isoformat(), json.dumps(payload, sort_keys=True)),
        action=action,
        details=_mask_value(payload),
        created_at=now,
    )


def append_audit_log(path: Path, event: AuditEvent) -> None:
    """Append a JSON-lines audit event to the project audit log."""

    line = {
        "id": event.id,
        "action": event.action,
        "details": event.details,
        "created_at": event.created_at.isoformat(),
    }
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(line, sort_keys=True) + "\n")
