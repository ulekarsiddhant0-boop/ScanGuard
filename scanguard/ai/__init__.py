"""AI provider helpers."""

from __future__ import annotations

import json
import os
from typing import Any

from scanguard.ai.base import AIProvider
from scanguard.ai.gemini_provider import GeminiProvider
from scanguard.ai.groq_provider import GroqProvider
from scanguard.ai.ollama_provider import OllamaProvider
from scanguard.ai.prompt_manager import PromptManager
from scanguard.ai.safety import build_safe_prompt, wrap_untrusted_scan_evidence
from scanguard.constants import DEFAULT_GROQ_MODEL, DEFAULT_OLLAMA_URL
from scanguard.models import Finding, ProjectConfig


def get_provider(config: ProjectConfig, prompt_manager: PromptManager | None = None) -> AIProvider | None:
    """Return the configured AI provider when it is usable."""

    provider_name = config.provider.strip().lower()
    if provider_name == "gemini":
        api_key = os.getenv("GEMINI_API_KEY", "")
        if not api_key:
            return None
        model = config.model or "gemini-2.5-flash"
        return GeminiProvider(api_key=api_key, model=model)
    if provider_name == "ollama":
        base_url = os.getenv("OLLAMA_BASE_URL", DEFAULT_OLLAMA_URL)
        model = config.model or "llama3.1"
        return OllamaProvider(base_url=base_url, model=model)
    if provider_name == "groq":
        api_key = os.getenv("GROQ_API_KEY", "")
        if not api_key:
            return None
        system_prompt = (
            prompt_manager.load_groq_system_prompt()
            if prompt_manager is not None
            else "You are ScanGuard, a defensive cybersecurity assistant."
        )
        model = config.model or DEFAULT_GROQ_MODEL
        return GroqProvider(api_key=api_key, model=model, system_prompt=system_prompt)
    return None


def enrich_finding_offline(finding: Finding) -> Finding:
    """Provide deterministic fallback text when AI is unavailable."""

    business_impact = finding.business_impact or (
        f"If left unresolved, {finding.title.lower()} could affect system hardening, data protection,"
        " or user trust depending on the role of the affected asset."
    )
    technical_impact = finding.technical_impact or (
        "The imported evidence suggests a configuration or exposure that should be addressed or"
        " documented as accepted risk."
    )
    remediation = finding.remediation or (
        "Review the affected service or application setting, restrict unnecessary exposure, and"
        " apply vendor or configuration guidance appropriate for the affected technology."
    )
    safe_reproduction_summary = finding.safe_reproduction_summary or (
        "Confirm the finding using the same approved evidence source or by reviewing the relevant"
        " configuration in a controlled environment."
    )
    false_positive_notes = finding.false_positive_notes or (
        "Manual verification may be required when the imported evidence reflects a transient response,"
        " reverse proxy behavior, or incomplete scanner context."
    )
    return finding.model_copy(
        update={
            "business_impact": business_impact,
            "technical_impact": technical_impact,
            "remediation": remediation,
            "safe_reproduction_summary": safe_reproduction_summary,
            "false_positive_notes": false_positive_notes,
        }
    )


def enrich_finding_with_ai(
    provider: AIProvider,
    prompt_manager: PromptManager,
    finding: Finding,
) -> Finding:
    """Use AI to improve wording while keeping the actual finding grounded in evidence."""

    editable_prompt = prompt_manager.load_report_prompt()
    evidence_block = wrap_untrusted_scan_evidence("\n".join(finding.evidence))
    request_prompt = build_safe_prompt(
        editable_prompt=editable_prompt,
        task_prompt=(
            "Return JSON only. Improve the clarity of the following defensive report fields for a"
            " single finding without inventing facts: business_impact, technical_impact,"
            " safe_reproduction_summary, remediation, false_positive_notes."
        ),
        evidence_blocks=[
            evidence_block,
            f"Finding title: {finding.title}",
            f"Description: {finding.description}",
            f"Severity: {finding.severity.value}",
            f"Confidence: {finding.confidence.value}",
        ],
    )
    schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "business_impact": {"type": "string"},
            "technical_impact": {"type": "string"},
            "safe_reproduction_summary": {"type": "string"},
            "remediation": {"type": "string"},
            "false_positive_notes": {"type": "string"},
        },
        "required": [
            "business_impact",
            "technical_impact",
            "safe_reproduction_summary",
            "remediation",
            "false_positive_notes",
        ],
    }
    payload = provider.generate_json(request_prompt, schema)
    return finding.model_copy(
        update={
            "business_impact": payload.get("business_impact", finding.business_impact),
            "technical_impact": payload.get("technical_impact", finding.technical_impact),
            "safe_reproduction_summary": payload.get(
                "safe_reproduction_summary", finding.safe_reproduction_summary
            ),
            "remediation": payload.get("remediation", finding.remediation),
            "false_positive_notes": payload.get(
                "false_positive_notes", finding.false_positive_notes
            ),
        }
    )


def build_report_summary_with_ai(
    provider: AIProvider,
    prompt_manager: PromptManager,
    findings: list[Finding],
) -> dict[str, str]:
    """Generate an AI-written executive summary and roadmap summary."""

    report_prompt = prompt_manager.load_report_prompt()
    evidence_payload = {
        "findings": [
            {
                "title": finding.title,
                "severity": finding.severity.value,
                "confidence": finding.confidence.value,
                "asset": finding.affected_asset,
            }
            for finding in findings
        ]
    }
    prompt = build_safe_prompt(
        editable_prompt=report_prompt,
        task_prompt=(
            "Return JSON only with keys executive_summary and prioritized_fix_roadmap_summary."
            " Summarize the findings in professional, evidence-based language."
        ),
        evidence_blocks=[wrap_untrusted_scan_evidence(json.dumps(evidence_payload, indent=2))],
    )
    schema = {
        "type": "object",
        "properties": {
            "executive_summary": {"type": "string"},
            "prioritized_fix_roadmap_summary": {"type": "string"},
        },
        "required": ["executive_summary", "prioritized_fix_roadmap_summary"],
    }
    return provider.generate_json(prompt, schema)
