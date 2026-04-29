from __future__ import annotations

from vulnreport.ai.base import AIProvider


class GroqProvider(AIProvider):
    provider_name = "groq"

    def generate_text(self, prompt: str) -> str:
        api_key = self.require_env("GROQ_API_KEY")
        response = self._post_json(
            url="https://api.groq.com/openai/v1/chat/completions",
            headers={"Authorization": f"Bearer {api_key}"},
            payload={
                "model": self.model,
                "temperature": 0.1,
                "messages": [{"role": "user", "content": prompt}],
            },
        )
        choices = response.get("choices") or []
        if not choices:
            return ""
        return choices[0].get("message", {}).get("content", "")

