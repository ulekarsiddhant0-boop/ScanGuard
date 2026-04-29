from __future__ import annotations

from collections import Counter

from vulnreport.ai.base import AIProvider, AIProviderError
from vulnreport.ai.prompt_manager import PromptManager
from vulnreport.ai.safety import build_layered_prompt, wrap_untrusted_evidence
from vulnreport.models import (
    ConfidenceLevel,
    Finding,
    FindingEnrichment,
    ImportRecord,
    ReportMetadata,
    ReportPayload,
    ReportSections,
    SeverityLevel,
    ToolExecutionRecord,
)
from vulnreport.rules.severity_rules import SEVERITY_ORDER


class ReportWriter:
    def __init__(self, prompt_manager: PromptManager, provider: AIProvider | None = None) -> None:
        self.prompt_manager = prompt_manager
        self.provider = provider

    def enrich_findings(self, findings: list[Finding]) -> list[Finding]:
        if not self.provider:
            return findings

        enriched: list[Finding] = []
        system_prompt = self.prompt_manager.load_system_prompt()
        for finding in findings:
            evidence_block = wrap_untrusted_evidence("\n".join(finding.evidence[:20]))
            task_prompt = (
                "Return JSON matching the FindingEnrichment schema. Improve the business impact, "
                "technical impact, safe reproduction summary, remediation, and note whether the "
                "severity should be changed. Stay conservative and evidence-based."
            )
            layered_prompt = build_layered_prompt(
                user_system_prompt=system_prompt,
                task_prompt=task_prompt,
                evidence_blocks=[
                    f"Finding title: {finding.title}",
                    f"Affected asset: {finding.affected_asset}",
                    f"Current severity: {finding.severity.value}",
                    f"Current confidence: {finding.confidence.value}",
                    evidence_block,
                ],
            )
            try:
                enrichment = self.provider.generate_json(layered_prompt, FindingEnrichment)
            except (AIProviderError, ValueError):
                enriched.append(finding)
                continue
            enriched.append(_merge_enrichment(finding, enrichment))
        return enriched

    def write_report_sections(self, findings: list[Finding], scope_items: list[str]) -> ReportSections:
        fallback = _fallback_sections(findings, scope_items)
        if not self.provider:
            return fallback

        system_prompt = self.prompt_manager.load_system_prompt()
        report_prompt = self.prompt_manager.load_report_prompt()
        summary_lines = [
            f"{finding.title} | {finding.affected_asset} | {finding.severity.value} | {finding.confidence.value}"
            for finding in findings[:50]
        ]
        layered_prompt = build_layered_prompt(
            user_system_prompt=system_prompt,
            task_prompt=(
                f"{report_prompt}\n"
                "Return JSON matching the ReportSections schema. Keep claims strictly tied to evidence, "
                "include manual verification language when needed, and do not mention exploitation unless proven."
            ),
            evidence_blocks=[wrap_untrusted_evidence("\n".join(summary_lines))],
        )
        try:
            return self.provider.write_report_sections(layered_prompt)
        except (AIProviderError, ValueError):
            return fallback

    def build_report_payload(
        self,
        *,
        project: str,
        findings: list[Finding],
        imports: list[ImportRecord],
        tool_runs: list[ToolExecutionRecord],
        scope_items: list[str],
    ) -> ReportPayload:
        sections = self.write_report_sections(findings, scope_items)
        counts = Counter(finding.severity.value for finding in findings)
        metadata = ReportMetadata(
            project=project,
            tools_used=sorted({finding.scanner_source for finding in findings}),
            scope_items=scope_items,
            imported_files=imports,
            tool_versions=tool_runs,
            findings_by_severity=dict(counts),
        )
        return ReportPayload(metadata=metadata, sections=sections, findings=findings)


def _merge_enrichment(finding: Finding, enrichment: FindingEnrichment) -> Finding:
    updated = finding.model_copy(deep=True)
    updated.business_impact = enrichment.business_impact
    updated.technical_impact = enrichment.technical_impact
    updated.reproduction_steps_safe = enrichment.reproduction_steps_safe
    updated.remediation = enrichment.remediation
    updated.references = sorted(set([*updated.references, *enrichment.references]))
    updated.false_positive_notes = enrichment.false_positive_notes or updated.false_positive_notes
    rationale_lines = [updated.analysis_rationale] if updated.analysis_rationale else []
    rationale_lines.append(enrichment.analysis_rationale)
    if enrichment.suggested_severity and _should_raise_severity(updated, enrichment.suggested_severity):
        updated.severity = enrichment.suggested_severity
        rationale_lines.append(f"AI suggestion applied: severity raised to {updated.severity.value}.")
    if enrichment.suggested_confidence and enrichment.suggested_confidence != ConfidenceLevel.INFORMATIONAL:
        updated.confidence = enrichment.suggested_confidence
    updated.analysis_rationale = "\n".join(line for line in rationale_lines if line)
    return updated


def _should_raise_severity(finding: Finding, suggestion: SeverityLevel) -> bool:
    if SEVERITY_ORDER[suggestion] <= SEVERITY_ORDER[finding.severity]:
        return False
    return finding.confidence in {ConfidenceLevel.LIKELY, ConfidenceLevel.CONFIRMED}


def _fallback_sections(findings: list[Finding], scope_items: list[str]) -> ReportSections:
    counts = Counter(finding.severity.value for finding in findings)
    executive_summary = (
        f"The assessment dataset contains {len(findings)} findings. "
        f"Severity distribution: critical {counts.get('critical', 0)}, high {counts.get('high', 0)}, "
        f"medium {counts.get('medium', 0)}, low {counts.get('low', 0)}, info {counts.get('info', 0)}. "
        "All findings are derived from imported evidence and should be manually verified where confidence is not confirmed."
    )
    scope = (
        ", ".join(scope_items)
        if scope_items
        else "Scope was inferred from imported scan artifacts and any explicitly authorized targets."
    )
    methodology = (
        "Findings were imported from authorized scanner outputs, normalized into a shared schema, "
        "deduplicated, ranked with deterministic severity rules, and optionally enriched with AI under a fixed safety policy."
    )
    risk_methodology = (
        "Severity is assigned conservatively using rule-based logic first, then optionally refined with AI suggestions "
        "only when the supporting evidence is strong. Confidence tracks how directly the evidence supports the claim."
    )
    roadmap = (
        "Prioritize confirmed critical and high findings first, then address medium-risk exposure points, "
        "and finally close out low-risk hardening gaps such as missing headers and version disclosure."
    )
    return ReportSections(
        executive_summary=executive_summary,
        scope=scope,
        methodology=methodology,
        risk_rating_methodology=risk_methodology,
        prioritized_fix_roadmap=roadmap,
    )

