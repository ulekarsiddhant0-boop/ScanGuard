"""Data access repository for ScanGuard."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from scanguard.db import Database
from scanguard.exceptions import DatabaseError
from scanguard.models import AuditEvent, Finding, ImportedFile, ProjectConfig


class Repository:
    """Repository for findings, imports, config, and audit events."""

    def __init__(self, database: Database) -> None:
        self.database = database

    def initialize(self) -> None:
        self.database.initialize()

    def save_config(self, config: ProjectConfig) -> None:
        query = """
        INSERT INTO config (project_name, provider, model, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(project_name) DO UPDATE SET
            provider = excluded.provider,
            model = excluded.model,
            updated_at = excluded.updated_at
        """
        with self.database.connect() as connection:
            try:
                connection.execute(
                    query,
                    (
                        config.project_name,
                        config.provider,
                        config.model,
                        config.created_at.isoformat(),
                        config.updated_at.isoformat(),
                    ),
                )
            except sqlite3.Error as exc:
                raise DatabaseError("Unable to save project configuration.") from exc

    def load_config(self) -> ProjectConfig | None:
        with self.database.connect() as connection:
            row = connection.execute(
                """
                SELECT project_name, provider, model, created_at, updated_at
                FROM config
                ORDER BY updated_at DESC
                LIMIT 1
                """
            ).fetchone()
        if row is None:
            return None
        return ProjectConfig(
            project_name=row["project_name"],
            provider=row["provider"],
            model=row["model"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def record_imported_file(self, imported_file: ImportedFile) -> None:
        with self.database.connect() as connection:
            try:
                connection.execute(
                    """
                    INSERT OR REPLACE INTO imported_files
                    (id, path, parser_type, sha256, imported_at, finding_count)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        imported_file.id,
                        imported_file.path,
                        imported_file.parser_type,
                        imported_file.sha256,
                        imported_file.imported_at.isoformat(),
                        imported_file.finding_count,
                    ),
                )
            except sqlite3.Error as exc:
                raise DatabaseError("Unable to record imported file metadata.") from exc

    def list_imported_files(self) -> list[ImportedFile]:
        with self.database.connect() as connection:
            rows = connection.execute(
                """
                SELECT id, path, parser_type, sha256, imported_at, finding_count
                FROM imported_files
                ORDER BY imported_at ASC
                """
            ).fetchall()
        return [
            ImportedFile(
                id=row["id"],
                path=row["path"],
                parser_type=row["parser_type"],
                sha256=row["sha256"],
                imported_at=row["imported_at"],
                finding_count=row["finding_count"],
            )
            for row in rows
        ]

    def replace_findings(self, findings: list[Finding], status: str) -> None:
        with self.database.connect() as connection:
            try:
                connection.execute("DELETE FROM findings WHERE status = ?", (status,))
                for finding in findings:
                    connection.execute(
                        """
                        INSERT INTO findings (
                            id,
                            status,
                            title,
                            description,
                            affected_asset,
                            affected_endpoint,
                            affected_port,
                            protocol,
                            evidence_json,
                            scanner_source,
                            raw_source_file,
                            confidence,
                            severity,
                            cvss_score,
                            cwe,
                            owasp_category,
                            business_impact,
                            technical_impact,
                            safe_reproduction_summary,
                            remediation,
                            references_json,
                            false_positive_notes,
                            created_at,
                            updated_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        self._finding_values(finding, status),
                    )
            except sqlite3.Error as exc:
                raise DatabaseError(f"Unable to replace findings for status '{status}'.") from exc

    def add_imported_findings(self, findings: list[Finding]) -> None:
        with self.database.connect() as connection:
            try:
                for finding in findings:
                    connection.execute(
                        """
                        INSERT OR REPLACE INTO findings (
                            id,
                            status,
                            title,
                            description,
                            affected_asset,
                            affected_endpoint,
                            affected_port,
                            protocol,
                            evidence_json,
                            scanner_source,
                            raw_source_file,
                            confidence,
                            severity,
                            cvss_score,
                            cwe,
                            owasp_category,
                            business_impact,
                            technical_impact,
                            safe_reproduction_summary,
                            remediation,
                            references_json,
                            false_positive_notes,
                            created_at,
                            updated_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        self._finding_values(finding, "imported"),
                    )
            except sqlite3.Error as exc:
                raise DatabaseError("Unable to store imported findings.") from exc

    def list_findings(self, status: str | None = None) -> list[Finding]:
        query = """
        SELECT
            id,
            title,
            description,
            affected_asset,
            affected_endpoint,
            affected_port,
            protocol,
            evidence_json,
            scanner_source,
            raw_source_file,
            confidence,
            severity,
            cvss_score,
            cwe,
            owasp_category,
            business_impact,
            technical_impact,
            safe_reproduction_summary,
            remediation,
            references_json,
            false_positive_notes,
            created_at,
            updated_at
        FROM findings
        """
        params: tuple[Any, ...] = ()
        if status:
            query += " WHERE status = ?"
            params = (status,)
        query += " ORDER BY severity DESC, updated_at DESC"

        with self.database.connect() as connection:
            rows = connection.execute(query, params).fetchall()
        return [self._row_to_finding(row) for row in rows]

    def count_findings(self, status: str | None = None) -> int:
        query = "SELECT COUNT(*) AS count FROM findings"
        params: tuple[Any, ...] = ()
        if status:
            query += " WHERE status = ?"
            params = (status,)
        with self.database.connect() as connection:
            row = connection.execute(query, params).fetchone()
        return int(row["count"]) if row else 0

    def add_audit_event(self, event: AuditEvent) -> None:
        with self.database.connect() as connection:
            try:
                connection.execute(
                    """
                    INSERT OR REPLACE INTO audit_events (id, action, details_json, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        event.id,
                        event.action,
                        json.dumps(event.details, sort_keys=True),
                        event.created_at.isoformat(),
                    ),
                )
            except sqlite3.Error as exc:
                raise DatabaseError("Unable to store audit event.") from exc

    def list_audit_events(self) -> list[AuditEvent]:
        with self.database.connect() as connection:
            rows = connection.execute(
                """
                SELECT id, action, details_json, created_at
                FROM audit_events
                ORDER BY created_at ASC
                """
            ).fetchall()
        return [
            AuditEvent(
                id=row["id"],
                action=row["action"],
                details=json.loads(row["details_json"]),
                created_at=row["created_at"],
            )
            for row in rows
        ]

    @staticmethod
    def _finding_values(finding: Finding, status: str) -> tuple[Any, ...]:
        return (
            finding.id,
            status,
            finding.title,
            finding.description,
            finding.affected_asset,
            finding.affected_endpoint,
            finding.affected_port,
            finding.protocol,
            json.dumps(finding.evidence, sort_keys=True),
            finding.scanner_source,
            finding.raw_source_file,
            finding.confidence.value,
            finding.severity.value,
            finding.cvss_score,
            finding.cwe,
            finding.owasp_category,
            finding.business_impact,
            finding.technical_impact,
            finding.safe_reproduction_summary,
            finding.remediation,
            json.dumps(finding.references, sort_keys=True),
            finding.false_positive_notes,
            finding.created_at.isoformat(),
            finding.updated_at.isoformat(),
        )

    @staticmethod
    def _row_to_finding(row: sqlite3.Row) -> Finding:
        return Finding(
            id=row["id"],
            title=row["title"],
            description=row["description"],
            affected_asset=row["affected_asset"],
            affected_endpoint=row["affected_endpoint"],
            affected_port=row["affected_port"],
            protocol=row["protocol"],
            evidence=json.loads(row["evidence_json"]),
            scanner_source=row["scanner_source"],
            raw_source_file=row["raw_source_file"],
            confidence=row["confidence"],
            severity=row["severity"],
            cvss_score=row["cvss_score"],
            cwe=row["cwe"],
            owasp_category=row["owasp_category"],
            business_impact=row["business_impact"],
            technical_impact=row["technical_impact"],
            safe_reproduction_summary=row["safe_reproduction_summary"],
            remediation=row["remediation"],
            references=json.loads(row["references_json"]),
            false_positive_notes=row["false_positive_notes"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )
