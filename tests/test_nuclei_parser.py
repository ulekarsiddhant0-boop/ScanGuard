from pathlib import Path

from scanguard.models import SeverityLevel
from scanguard.parsers.nuclei_parser import NucleiParser
from tests.helpers import cleanup_scratch_dir, make_scratch_dir


EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples" / "scans"


def test_nuclei_parser_parses_valid_jsonl() -> None:
    findings = NucleiParser().parse(EXAMPLES_DIR / "sample_nuclei.jsonl")

    assert len(findings) == 2
    assert findings[0].scanner_source == "nuclei"


def test_nuclei_parser_skips_invalid_json_lines_gracefully() -> None:
    scratch = make_scratch_dir("nuclei-mixed")
    try:
        jsonl_path = scratch / "mixed.jsonl"
        jsonl_path.write_text(
            "\n".join(
                [
                    '{"template-id":"valid","info":{"name":"Missing X-Frame-Options Header","severity":"low"}}',
                    "{not-valid-json}",
                ]
            ),
            encoding="utf-8",
        )

        findings = NucleiParser().parse(jsonl_path)

        assert len(findings) == 1
    finally:
        cleanup_scratch_dir(scratch)


def test_nuclei_parser_maps_severity_correctly() -> None:
    findings = NucleiParser().parse(EXAMPLES_DIR / "sample_nuclei.jsonl")

    severity_by_title = {finding.title: finding.severity for finding in findings}
    assert severity_by_title["Missing X-Frame-Options Header"] is SeverityLevel.LOW
    assert severity_by_title["Nginx Technology Detected"] is SeverityLevel.INFO
