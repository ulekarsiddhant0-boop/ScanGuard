"""Base parser types."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from scanguard.models import Finding


class BaseParser(ABC):
    """Base class for evidence parsers."""

    parser_type: str

    @abstractmethod
    def parse(self, file_path: Path) -> list[Finding]:
        """Parse findings from a file."""
