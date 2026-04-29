from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SeverityLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ConfidenceLevel(str, Enum):
    CONFIRMED = "confirmed"
    LIKELY = "likely"
    POSSIBLE = "possible"
    INFORMATIONAL = "informational"


class TargetAuthorization(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str
    authorized: bool = True
    accepted_at: datetime = Field(default_factory=utc_now)


class CommandPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dry_run_by_default: bool = True
    confirm_by_default: bool = True
    allow_nuclei_normal_templates: bool = False


class ProjectConfigModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: str = "ollama"
    model: str = "llama3.1:8b-instruct"
    offline_mode: bool = False
    active_project: str = "default"
    authorized_targets: list[TargetAuthorization] = Field(default_factory=list)
    command_policy: CommandPolicy = Field(default_factory=CommandPolicy)


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    affected_asset: str
    affected_endpoint: str | None = None
    affected_port: int | None = None
    protocol: str | None = None
    evidence: list[str] = Field(default_factory=list)
    scanner_source: str
    raw_source_file: str
    confidence: ConfidenceLevel = ConfidenceLevel.POSSIBLE
    severity: SeverityLevel = SeverityLevel.INFO
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cwe: str | None = None
    owasp_category: str | None = None
    business_impact: str = "Needs manual verification."
    technical_impact: str = "No technical impact statement available."
    reproduction_steps_safe: list[str] = Field(default_factory=list)
    remediation: str = "Needs manual review."
    references: list[str] = Field(default_factory=list)
    false_positive_notes: str | None = None
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    analysis_rationale: str | None = None
    dedupe_fingerprint: str | None = None
    merged_from: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)

    @field_validator("evidence", "references", "reproduction_steps_safe", "tags")
    @classmethod
    def _strip_list_values(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            candidate = item.strip()
            if candidate and candidate not in cleaned:
                cleaned.append(candidate)
        return cleaned

    @field_validator("cwe")
    @classmethod
    def _normalize_cwe(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().upper()
        if normalized.startswith("CWE-"):
            return normalized
        if normalized.isdigit():
            return f"CWE-{normalized}"
        return normalized


class ImportRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int | None = None
    project: str
    scanner_source: str
    source_file: str
    sha256: str
    imported_at: datetime = Field(default_factory=utc_now)
    metadata: dict[str, Any] = Field(default_factory=dict)


class SeverityDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    severity: SeverityLevel
    rationale: str
    rule_name: str


class FindingEnrichment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    business_impact: str
    technical_impact: str
    reproduction_steps_safe: list[str]
    remediation: str
    references: list[str] = Field(default_factory=list)
    false_positive_notes: str | None = None
    suggested_severity: SeverityLevel | None = None
    suggested_confidence: ConfidenceLevel | None = None
    analysis_rationale: str


class ReportSections(BaseModel):
    model_config = ConfigDict(extra="forbid")

    executive_summary: str
    scope: str
    methodology: str
    risk_rating_methodology: str
    prioritized_fix_roadmap: str


class ToolExecutionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    command: list[str]
    cwd: str
    dry_run: bool
    exit_code: int | None = None
    stdout_path: str | None = None
    stderr_path: str | None = None
    executed_at: datetime = Field(default_factory=utc_now)


class ReportMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project: str
    generated_at: datetime = Field(default_factory=utc_now)
    tools_used: list[str] = Field(default_factory=list)
    scope_items: list[str] = Field(default_factory=list)
    imported_files: list[ImportRecord] = Field(default_factory=list)
    tool_versions: list[ToolExecutionRecord] = Field(default_factory=list)
    findings_by_severity: dict[str, int] = Field(default_factory=dict)


class ReportPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    metadata: ReportMetadata
    sections: ReportSections
    findings: list[Finding]

