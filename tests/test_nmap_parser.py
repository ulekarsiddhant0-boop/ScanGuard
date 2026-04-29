from pathlib import Path

import pytest

from scanguard.exceptions import ParserError
from scanguard.parsers.nmap_parser import NmapParser
from tests.helpers import cleanup_scratch_dir, make_scratch_dir


EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples" / "scans"


def test_nmap_parser_parses_open_ports() -> None:
    parser = NmapParser()
    findings = parser.parse(EXAMPLES_DIR / "sample_nmap.xml")

    titles = {finding.title for finding in findings}
    assert "Open Port 80/tcp" in titles
    assert "Open Port 443/tcp" in titles
    assert "FTP Service Exposed" in titles


def test_nmap_parser_handles_missing_fields() -> None:
    scratch = make_scratch_dir("nmap-minimal")
    content = """<?xml version="1.0"?><nmaprun><host><address addr="198.51.100.10" />
    <ports><port protocol="tcp" portid="22"><state state="open" /></port></ports></host></nmaprun>"""
    try:
        xml_path = scratch / "minimal.xml"
        xml_path.write_text(content, encoding="utf-8")

        findings = NmapParser().parse(xml_path)

        assert any(finding.title == "Open Port 22/tcp" for finding in findings)
    finally:
        cleanup_scratch_dir(scratch)


def test_nmap_parser_raises_parser_error_on_malformed_xml() -> None:
    scratch = make_scratch_dir("nmap-broken")
    try:
        xml_path = scratch / "broken.xml"
        xml_path.write_text("<nmaprun><host>", encoding="utf-8")

        with pytest.raises(ParserError):
            NmapParser().parse(xml_path)
    finally:
        cleanup_scratch_dir(scratch)
