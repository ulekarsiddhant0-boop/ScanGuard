from pathlib import Path

from scanguard.parsers.headers_parser import HeadersParser


EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples" / "scans"


def test_headers_parser_detects_missing_security_headers() -> None:
    findings = HeadersParser().parse(EXAMPLES_DIR / "sample_headers.txt")

    titles = {finding.title for finding in findings}
    assert "Missing Strict-Transport-Security Header" in titles
    assert "Missing Content-Security-Policy Header" in titles
    assert "Missing X-Content-Type-Options Header" in titles


def test_headers_parser_detects_x_powered_by_and_server_banner() -> None:
    findings = HeadersParser().parse(EXAMPLES_DIR / "sample_headers.txt")

    titles = {finding.title for finding in findings}
    assert "X-Powered-By Disclosure" in titles
    assert "Server Banner Disclosure" in titles
