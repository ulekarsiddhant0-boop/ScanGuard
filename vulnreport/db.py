from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from vulnreport.models import Finding, ImportRecord, ToolExecutionRecord


class Database:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def initialize(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT NOT NULL,
                    project TEXT NOT NULL,
                    status TEXT NOT NULL,
                    fingerprint TEXT,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (id, project, status)
                );

                CREATE TABLE IF NOT EXISTS imports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project TEXT NOT NULL,
                    scanner_source TEXT NOT NULL,
                    source_file TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    imported_at TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS tool_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project TEXT NOT NULL,
                    command_json TEXT NOT NULL,
                    cwd TEXT NOT NULL,
                    dry_run INTEGER NOT NULL,
                    exit_code INTEGER,
                    stdout_path TEXT,
                    stderr_path TEXT,
                    executed_at TEXT NOT NULL
                );
                """
            )

    def replace_findings(self, project: str, findings: list[Finding], status: str) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM findings WHERE project = ? AND status = ?", (project, status))
            for finding in findings:
                conn.execute(
                    """
                    INSERT INTO findings (id, project, status, fingerprint, payload_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        finding.id,
                        project,
                        status,
                        finding.dedupe_fingerprint,
                        finding.model_dump_json(),
                        finding.created_at.isoformat(),
                        finding.updated_at.isoformat(),
                    ),
                )

    def add_imported_findings(self, project: str, findings: list[Finding]) -> None:
        with self.connect() as conn:
            for finding in findings:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO findings
                    (id, project, status, fingerprint, payload_json, created_at, updated_at)
                    VALUES (?, ?, 'imported', ?, ?, ?, ?)
                    """,
                    (
                        finding.id,
                        project,
                        finding.dedupe_fingerprint,
                        finding.model_dump_json(),
                        finding.created_at.isoformat(),
                        finding.updated_at.isoformat(),
                    ),
                )

    def load_findings(self, project: str, status: str | None = None) -> list[Finding]:
        with self.connect() as conn:
            if status is None:
                rows = conn.execute(
                    "SELECT payload_json FROM findings WHERE project = ? ORDER BY updated_at DESC",
                    (project,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT payload_json FROM findings
                    WHERE project = ? AND status = ?
                    ORDER BY updated_at DESC
                    """,
                    (project, status),
                ).fetchall()
        return [Finding.model_validate_json(row["payload_json"]) for row in rows]

    def record_import(self, record: ImportRecord) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO imports (project, scanner_source, source_file, sha256, imported_at, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    record.project,
                    record.scanner_source,
                    record.source_file,
                    record.sha256,
                    record.imported_at.isoformat(),
                    json.dumps(record.metadata, sort_keys=True),
                ),
            )

    def get_import_records(self, project: str) -> list[ImportRecord]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, project, scanner_source, source_file, sha256, imported_at, metadata_json
                FROM imports
                WHERE project = ?
                ORDER BY imported_at ASC
                """,
                (project,),
            ).fetchall()
        return [
            ImportRecord(
                id=row["id"],
                project=row["project"],
                scanner_source=row["scanner_source"],
                source_file=row["source_file"],
                sha256=row["sha256"],
                imported_at=row["imported_at"],
                metadata=json.loads(row["metadata_json"]),
            )
            for row in rows
        ]

    def record_tool_run(self, project: str, record: ToolExecutionRecord) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO tool_runs
                (project, command_json, cwd, dry_run, exit_code, stdout_path, stderr_path, executed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project,
                    json.dumps(record.command),
                    record.cwd,
                    1 if record.dry_run else 0,
                    record.exit_code,
                    record.stdout_path,
                    record.stderr_path,
                    record.executed_at.isoformat(),
                ),
            )

    def get_tool_runs(self, project: str) -> list[ToolExecutionRecord]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT command_json, cwd, dry_run, exit_code, stdout_path, stderr_path, executed_at
                FROM tool_runs
                WHERE project = ?
                ORDER BY executed_at ASC
                """,
                (project,),
            ).fetchall()
        return [
            ToolExecutionRecord(
                command=json.loads(row["command_json"]),
                cwd=row["cwd"],
                dry_run=bool(row["dry_run"]),
                exit_code=row["exit_code"],
                stdout_path=row["stdout_path"],
                stderr_path=row["stderr_path"],
                executed_at=row["executed_at"],
            )
            for row in rows
        ]

