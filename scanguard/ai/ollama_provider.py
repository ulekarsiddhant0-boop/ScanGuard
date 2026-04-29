"""Ollama provider implementation."""

from __future__ import annotations

from typing import Any

import httpx

from scanguard.ai.base import AIProvider
from scanguard.ai.safety import extract_json_payload
from scanguard.constants import AI_TIMEOUT_SECONDS
from scanguard.exceptions import AIProviderError


class OllamaProvider(AIProvider):
    """Ollama local API provider."""

    def __init__(self, base_url: str, model: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model

    def generate_text(self, prompt: str) -> str:
        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
        }
        data = self._post("/api/generate", payload)
        text = data.get("response", "")
        if not text:
            raise AIProviderError("Ollama returned an empty response.")
        return text

    def generate_json(self, prompt: str, schema: dict[str, Any]) -> dict[str, Any]:
        payload = {
            "model": self.model,
            "prompt": prompt,
            "format": schema,
            "stream": False,
        }
        data = self._post("/api/generate", payload)
        parsed = extract_json_payload(data.get("response", ""))
        if not isinstance(parsed, dict):
            raise AIProviderError("Ollama did not return a JSON object.")
        return parsed

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            with httpx.Client(timeout=AI_TIMEOUT_SECONDS) as client:
                response = client.post(f"{self.base_url}{path}", json=payload)
                response.raise_for_status()
        except httpx.HTTPError as exc:
            raise AIProviderError("Ollama request failed.") from exc
        return response.json()
