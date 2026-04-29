"""Analysis exports."""

from scanguard.analysis.confidence import assign_confidence, merge_confidence
from scanguard.analysis.dedupe import deduplicate_findings
from scanguard.analysis.mapping import apply_mappings
from scanguard.analysis.severity import apply_severity_rules

__all__ = [
    "apply_mappings",
    "apply_severity_rules",
    "assign_confidence",
    "deduplicate_findings",
    "merge_confidence",
]
