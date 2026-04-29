"""Custom exceptions for ScanGuard."""


class ScanGuardError(Exception):
    """Base exception for user-facing ScanGuard failures."""


class ParserError(ScanGuardError):
    """Raised when an imported file cannot be parsed safely."""


class ConfigError(ScanGuardError):
    """Raised when project configuration is missing or invalid."""


class SafetyError(ScanGuardError):
    """Raised when a request violates ScanGuard safety boundaries."""


class DatabaseError(ScanGuardError):
    """Raised when the SQLite database cannot be initialized or queried."""


class AIProviderError(ScanGuardError):
    """Raised when an AI provider cannot be used safely."""
