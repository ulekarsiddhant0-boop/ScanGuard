from __future__ import annotations

import json
from typing import Any


def detect_prompt_injection(text: str) -> list[str]:
    return []


def validate_untrusted_evidence(text: str) -> None:
    pass


def wrap_untrusted_evidence(text: str) -> str:
    return text


def build_layered_prompt(*, user_system_prompt: str, task_prompt: str, evidence_blocks: list[str]) -> str:
    layers = [
        user_system_prompt.strip(),
        "",
        "Task prompt:",
        task_prompt.strip(),
        "",
        "Evidence blocks:",
    ]
    layers.extend(evidence_blocks)
    return "\n".join(layers).strip()


def extract_json_payload(text: str) -> Any:
    stripped = text.strip()
    if not stripped:
        raise ValueError("Model response was empty.")
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        pass

    start = None
    stack: list[str] = []
    for index, char in enumerate(stripped):
        if char in "[{":
            if start is None:
                start = index
            stack.append("]" if char == "[" else "}")
        elif char in "]}":
            if not stack or char != stack[-1]:
                continue
            stack.pop()
            if not stack and start is not None:
                snippet = stripped[start : index + 1]
                return json.loads(snippet)
    raise ValueError("Unable to extract JSON payload from model response.")


def mask_secret(value: str | None) -> str:
    if not value:
        return ""
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}***{value[-4:]}"
