from pathlib import Path

from scanguard.parsers.whatweb_parser import WhatWebParser


EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples" / "scans"


def test_whatweb_parser_parses_json_output() -> None:
    findings = WhatWebParser().parse(EXAMPLES_DIR / "sample_whatweb.json")

    titles = {finding.title for finding in findings}
    assert titles == {
        "Outdated jQuery Library",
        "PHP EOL Version Exposure",
        "Technology Version Disclosure: Apache",
    }
    assert all(finding.scanner_source == "whatweb" for finding in findings)


def test_whatweb_parser_parses_text_output_and_keeps_versions() -> None:
    findings = WhatWebParser().parse(EXAMPLES_DIR / "sample_whatweb.txt")

    apache_finding = next(
        finding for finding in findings if finding.title == "Technology Version Disclosure: Apache"
    )

    assert len(findings) == 3
    assert apache_finding.affected_asset == "https://college-site.example"
    assert apache_finding.affected_endpoint == "https://college-site.example"
    assert "Version(s): 2.4.57" in apache_finding.evidence
