from __future__ import annotations

import json
import os
import time
from abc import ABC, abstractmethod
from typing import TypeVar

import httpx
from pydantic import BaseModel

from vulnreport.ai.safety import extract_json_payload
from vulnreport.models import Finding, ReportSections

ModelT = TypeVar("ModelT", bound=BaseModel)


class AIProviderError(RuntimeError):
    pass


class AIProvider(ABC):
    provider_name = "base"

    def __init__(self, *, model: str, timeout: float = 45.0, max_retries: int = 3) -> None:
        self.model = model
        self.timeout = timeout
        self.max_retries = max_retries

    @abstractmethod
    def generate_text(self, prompt: str) -> str:
        raise NotImplementedError

    def generate_json(self, prompt: str, schema: type[ModelT]) -> ModelT:
        raw = self.generate_text(prompt)
        payload = extract_json_payload(raw)
        return schema.model_validate(payload)

    def summarize_findings(self, findings: list[Finding]) -> str:
        summary_lines = [
            f"- {finding.title} on {finding.affected_asset} ({finding.severity.value}, {finding.confidence.value})"
            for finding in findings
        ]
        prompt = "Summarize these findings conservatively:\n" + "\n".join(summary_lines)
        return self.generate_text(prompt)

    def write_report_sections(self, prompt: str) -> ReportSections:
        return self.generate_json(prompt, ReportSections)

    def _post_json(
        self,
        *,
        url: str,
        headers: dict[str, str] | None = None,
        payload: dict | None = None,
    ) -> dict:
        last_error: Exception | None = None
        with httpx.Client(timeout=self.timeout) as client:
            for attempt in range(1, self.max_retries + 1):
                try:
                    response = client.post(url, headers=headers, json=payload)
                    if response.status_code in {429, 500, 502, 503, 504} and attempt < self.max_retries:
                        time.sleep(min(2**attempt, 8))
                        continue
                    response.raise_for_status()
                    return response.json()
                except (httpx.HTTPError, json.JSONDecodeError) as exc:
                    last_error = exc
                    if attempt == self.max_retries:
                        break
                    time.sleep(min(2**attempt, 8))
        raise AIProviderError(f"{self.provider_name} request failed: {last_error}")

    @staticmethod
    def require_env(var_name: str) -> str:
        value = os.environ.get(var_name)
        if not value:
            raise AIProviderError(f"Required environment variable is not set: {var_name}")
        return value

