"""AI provider abstractions."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class AIProvider(ABC):
    """Provider interface for defensive report-writing helpers."""

    model: str

    @abstractmethod
    def generate_text(self, prompt: str) -> str:
        """Generate plain text from a prompt."""

    @abstractmethod
    def generate_json(self, prompt: str, schema: dict[str, Any]) -> dict[str, Any]:
        """Generate a JSON object that matches the supplied schema."""
