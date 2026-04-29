from __future__ import annotations

from vulnreport.ai.base import AIProvider


class GeminiProvider(AIProvider):
    provider_name = "gemini"

    def generate_text(self, prompt: str) -> str:
        api_key = self.require_env("GEMINI_API_KEY")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent?key={api_key}"
        payload = {
            "contents": [
                {
                    "role": "user",
                    "parts": [{"text": prompt}],
                }
            ]
        }
        response = self._post_json(url=url, payload=payload)
        candidates = response.get("candidates") or []
        if not candidates:
            return ""
        parts = candidates[0].get("content", {}).get("parts", [])
        return "\n".join(part.get("text", "") for part in parts if part.get("text"))

