"""Groq Llama provider implementation."""

from __future__ import annotations

from typing import Any

import httpx

from scanguard.ai.base import AIProvider
from scanguard.ai.safety import extract_json_payload
from scanguard.constants import AI_TIMEOUT_SECONDS, DEFAULT_GROQ_API_URL
from scanguard.exceptions import AIProviderError


class GroqProvider(AIProvider):
    """Groq OpenAI-compatible chat completion provider."""

    def __init__(self, api_key: str, model: str, system_prompt: str) -> None:
        self.api_key = api_key
        self.model = model
        self.system_prompt = system_prompt
        self.base_url = DEFAULT_GROQ_API_URL

    def generate_text(self, prompt: str) -> str:
        data = self._post(
            {
                "model": self.model,
                "messages": self._messages(prompt),
                "temperature": 0.2,
            }
        )
        return self._extract_text(data)

    def generate_json(self, prompt: str, schema: dict[str, Any]) -> dict[str, Any]:
        schema_prompt = "\n".join(
            [
                prompt,
                "",
                "Return a single JSON object matching this JSON Schema:",
                str(schema),
            ]
        )
        data = self._post(
            {
                "model": self.model,
                "messages": self._messages(schema_prompt),
                "temperature": 0.1,
                "response_format": {"type": "json_object"},
            }
        )
        parsed = extract_json_payload(self._extract_text(data))
        if not isinstance(parsed, dict):
            raise AIProviderError("Groq did not return a JSON object.")
        return parsed

    def _messages(self, prompt: str) -> list[dict[str, str]]:
        return [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": prompt},
        ]

    def _post(self, payload: dict[str, Any]) -> dict[str, Any]:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        try:
            with httpx.Client(timeout=AI_TIMEOUT_SECONDS) as client:
                response = client.post(self.base_url, headers=headers, json=payload)
                response.raise_for_status()
        except httpx.HTTPError as exc:
            raise AIProviderError("Groq request failed.") from exc
        return response.json()

    @staticmethod
    def _extract_text(data: dict[str, Any]) -> str:
        choices = data.get("choices") or []
        if not choices:
            raise AIProviderError("Groq returned no response choices.")
        message = choices[0].get("message") or {}
        text = message.get("content", "")
        if not text:
            raise AIProviderError("Groq returned an empty response.")
        return text
