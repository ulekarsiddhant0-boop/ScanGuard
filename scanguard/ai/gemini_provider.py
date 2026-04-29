"""Gemini provider implementation."""

from __future__ import annotations

from typing import Any

import httpx

from scanguard.ai.base import AIProvider
from scanguard.ai.safety import extract_json_payload
from scanguard.constants import AI_TIMEOUT_SECONDS
from scanguard.exceptions import AIProviderError


class GeminiProvider(AIProvider):
    """Google Gemini REST API provider."""

    def __init__(self, api_key: str, model: str) -> None:
        self.api_key = api_key
        self.model = model
        self.base_url = "https://generativelanguage.googleapis.com/v1beta"

    def generate_text(self, prompt: str) -> str:
        payload = {
            "contents": [{"parts": [{"text": prompt}]}],
        }
        data = self._post(f"/models/{self.model}:generateContent", payload)
        return self._extract_text(data)

    def generate_json(self, prompt: str, schema: dict[str, Any]) -> dict[str, Any]:
        payload = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {
                "responseMimeType": "application/json",
                "responseSchema": schema,
            },
        }
        data = self._post(f"/models/{self.model}:generateContent", payload)
        text = self._extract_text(data)
        parsed = extract_json_payload(text)
        if not isinstance(parsed, dict):
            raise AIProviderError("Gemini did not return a JSON object.")
        return parsed

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        params = {"key": self.api_key}
        try:
            with httpx.Client(timeout=AI_TIMEOUT_SECONDS) as client:
                response = client.post(url, params=params, json=payload)
                response.raise_for_status()
        except httpx.HTTPError as exc:
            raise AIProviderError("Gemini request failed.") from exc
        return response.json()

    @staticmethod
    def _extract_text(data: dict[str, Any]) -> str:
        candidates = data.get("candidates") or []
        if not candidates:
            raise AIProviderError("Gemini returned no response candidates.")
        content = candidates[0].get("content") or {}
        parts = content.get("parts") or []
        texts = [part.get("text", "") for part in parts if isinstance(part, dict)]
        text = "\n".join(item for item in texts if item)
        if not text:
            raise AIProviderError("Gemini returned an empty response.")
        return text
