"""SQLite connection wrapper."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from scanguard.exceptions import DatabaseError
from scanguard.storage.migrations import SCHEMA_SQL


class Database:
    """Thin SQLite wrapper for ScanGuard."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def connect(self) -> sqlite3.Connection:
        """Open a SQLite connection with row access."""

        try:
            connection = sqlite3.connect(self.path)
        except sqlite3.Error as exc:
            raise DatabaseError(f"Unable to open SQLite database: {self.path}") from exc
        connection.row_factory = sqlite3.Row
        return connection

    def initialize(self) -> None:
        """Create the database schema if it is missing."""

        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            try:
                connection.executescript(SCHEMA_SQL)
            except sqlite3.Error as exc:
                raise DatabaseError("Unable to initialize SQLite schema.") from exc

    def integrity_check(self) -> str:
        """Run a SQLite integrity check and return the result string."""

        with self.connect() as connection:
            try:
                row = connection.execute("PRAGMA integrity_check;").fetchone()
            except sqlite3.Error as exc:
                raise DatabaseError("Unable to validate SQLite database.") from exc
        return str(row[0]) if row else "unknown"
