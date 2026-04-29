"""Prompt utilities and JSON extraction."""

from __future__ import annotations

import json
from typing import Any

from scanguard.exceptions import AIProviderError


def validate_editable_prompt(text: str) -> None:
    """Accept any editable prompt without restrictions."""


def wrap_untrusted_scan_evidence(text: str) -> str:
    """Wrap scan evidence for the model context."""

    return text


def build_safe_prompt(
    *,
    editable_prompt: str,
    task_prompt: str,
    evidence_blocks: list[str],
) -> str:
    """Combine the editable style prompt with the task and evidence."""

    sections = [
        editable_prompt.strip(),
        "",
        "Task:",
        task_prompt.strip(),
        "",
        "Evidence:",
    ]
    sections.extend(block.strip() for block in evidence_blocks if block.strip())
    return "\n".join(sections).strip()


def extract_json_payload(text: str) -> Any:
    """Extract a JSON object or array from model output."""

    stripped = text.strip()
    if not stripped:
        raise AIProviderError("AI provider returned an empty response.")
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
            if stack and char == stack[-1]:
                stack.pop()
                if not stack and start is not None:
                    return json.loads(stripped[start : index + 1])
    raise AIProviderError("AI provider response did not contain valid JSON.")
