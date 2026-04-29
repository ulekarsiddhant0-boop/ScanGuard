"""Pydantic models for ScanGuard."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


def utc_now() -> datetime:
    """Return a UTC timestamp."""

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
    NEEDS_MANUAL_VERIFICATION = "needs_manual_verification"
    INFORMATIONAL = "informational"


class Finding(BaseModel):
    """Normalized vulnerability finding."""

    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    description: str
    affected_asset: str | None = None
    affected_endpoint: str | None = None
    affected_port: int | None = None
    protocol: str | None = None
    evidence: list[str] = Field(default_factory=list)
    scanner_source: str
    raw_source_file: str
    confidence: ConfidenceLevel
    severity: SeverityLevel
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cwe: str | None = None
    owasp_category: str | None = None
    business_impact: str | None = None
    technical_impact: str | None = None
    safe_reproduction_summary: str | None = None
    remediation: str | None = None
    references: list[str] = Field(default_factory=list)
    false_positive_notes: str | None = None
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)

    @field_validator("evidence", "references")
    @classmethod
    def dedupe_list_values(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            candidate = item.strip()
            if candidate and candidate not in cleaned:
                cleaned.append(candidate)
        return cleaned

    @field_validator("cwe")
    @classmethod
    def normalize_cwe(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().upper()
        if normalized.isdigit():
            return f"CWE-{normalized}"
        return normalized


class ImportedFile(BaseModel):
    """Imported evidence file metadata."""

    model_config = ConfigDict(extra="forbid")

    id: str
    path: str
    parser_type: str
    sha256: str
    imported_at: datetime = Field(default_factory=utc_now)
    finding_count: int


class ProjectConfig(BaseModel):
    """Project configuration persisted on disk and in SQLite."""

    model_config = ConfigDict(extra="forbid")

    project_name: str
    provider: str
    model: str
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class AuditEvent(BaseModel):
    """Audit event stored in the database."""

    model_config = ConfigDict(extra="forbid")

    id: str
    action: str
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=utc_now)


class ReportMetadata(BaseModel):
    """Metadata included in JSON and Markdown report generation."""

    model_config = ConfigDict(extra="forbid")

    project_name: str
    report_version: str
    generated_at: datetime = Field(default_factory=utc_now)
    imported_files: list[ImportedFile] = Field(default_factory=list)


class ReportPayload(BaseModel):
    """Serialized report payload."""

    model_config = ConfigDict(extra="forbid")

    metadata: ReportMetadata
    findings: list[Finding]
    executive_summary: str
    scope: str
    methodology: str
    tools_and_evidence: list[str]
    risk_rating_methodology: str
    prioritized_fix_roadmap: dict[str, list[str]]
    prioritized_fix_roadmap_summary: str | None = None
