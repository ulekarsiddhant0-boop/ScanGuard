from __future__ import annotations

from vulnreport.ai.anthropic_provider import AnthropicProvider
from vulnreport.ai.base import AIProvider
from vulnreport.ai.gemini_provider import GeminiProvider
from vulnreport.ai.groq_provider import GroqProvider
from vulnreport.ai.ollama_provider import OllamaProvider
from vulnreport.models import ProjectConfigModel


def get_provider(config: ProjectConfigModel) -> AIProvider | None:
    if config.offline_mode:
        return None

    provider = config.provider.lower()
    if provider == "gemini":
        return GeminiProvider(model=config.model)
    if provider == "groq":
        return GroqProvider(model=config.model)
    if provider == "anthropic":
        return AnthropicProvider(model=config.model)
    if provider == "ollama":
        return OllamaProvider(model=config.model)
    if provider in {"none", "offline"}:
        return None
    raise ValueError(f"Unsupported AI provider: {config.provider}")

