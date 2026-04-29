from __future__ import annotations

from vulnreport.ai.base import AIProvider


class AnthropicProvider(AIProvider):
    provider_name = "anthropic"

    def generate_text(self, prompt: str) -> str:
        api_key = self.require_env("ANTHROPIC_API_KEY")
        response = self._post_json(
            url="https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
            },
            payload={
                "model": self.model,
                "max_tokens": 1400,
                "temperature": 0.1,
                "messages": [{"role": "user", "content": prompt}],
            },
        )
        blocks = response.get("content") or []
        return "\n".join(block.get("text", "") for block in blocks if block.get("text"))

