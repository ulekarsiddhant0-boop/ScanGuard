from pathlib import Path

from scanguard.parsers.nikto_parser import NiktoParser


EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples" / "scans"


def test_nikto_parser_extracts_findings() -> None:
    findings = NiktoParser().parse(EXAMPLES_DIR / "sample_nikto.txt")

    titles = {finding.title for finding in findings}
    assert "Missing X-Frame-Options Header" in titles
    assert "Server Banner Disclosure" in titles
    assert any("OSVDB-3092" in reference for finding in findings for reference in finding.references)
