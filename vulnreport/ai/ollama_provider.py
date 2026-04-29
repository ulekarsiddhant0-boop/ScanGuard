from __future__ import annotations

import os

from vulnreport.ai.base import AIProvider


class OllamaProvider(AIProvider):
    provider_name = "ollama"

    def generate_text(self, prompt: str) -> str:
        base_url = os.environ.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
        response = self._post_json(
            url=f"{base_url}/api/generate",
            payload={
                "model": self.model,
                "prompt": prompt,
                "stream": False,
                "options": {"temperature": 0.1},
            },
        )
        return response.get("response", "")

