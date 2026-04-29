"""SQLite schema creation."""

from __future__ import annotations

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS findings (
    row_id INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL,
    status TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    affected_asset TEXT,
    affected_endpoint TEXT,
    affected_port INTEGER,
    protocol TEXT,
    evidence_json TEXT NOT NULL,
    scanner_source TEXT NOT NULL,
    raw_source_file TEXT NOT NULL,
    confidence TEXT NOT NULL,
    severity TEXT NOT NULL,
    cvss_score REAL,
    cwe TEXT,
    owasp_category TEXT,
    business_impact TEXT,
    technical_impact TEXT,
    safe_reproduction_summary TEXT,
    remediation TEXT,
    references_json TEXT NOT NULL,
    false_positive_notes TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(id, status)
);

CREATE TABLE IF NOT EXISTS imported_files (
    id TEXT PRIMARY KEY,
    path TEXT NOT NULL,
    parser_type TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    imported_at TEXT NOT NULL,
    finding_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS config (
    project_name TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    action TEXT NOT NULL,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""
