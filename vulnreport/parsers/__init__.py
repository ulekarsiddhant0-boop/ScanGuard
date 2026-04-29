from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from vulnreport.models import ConfidenceLevel, Finding, SeverityLevel, utc_now

ParserFunction = Callable[[Path, str | None], list[Finding]]


@dataclass(slots=True)
class ParseRequest:
    scanner: str
    source_path: Path
    asset_hint: str | None = None


def load_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def parse_scan(request: ParseRequest) -> list[Finding]:
    from vulnreport.parsers.generic_parser import (
        parse_burp_simple,
        parse_custom_csv,
        parse_generic_notes,
        parse_tls_output,
    )
    from vulnreport.parsers.headers_parser import parse_headers_text
    from vulnreport.parsers.nikto_parser import parse_nikto_text
    from vulnreport.parsers.nmap_parser import parse_nmap
    from vulnreport.parsers.nuclei_parser import parse_nuclei_jsonl
    from vulnreport.parsers.whatweb_parser import parse_whatweb
    from vulnreport.parsers.zap_parser import parse_zap_json

    scanner = request.scanner.lower()
    registry: dict[str, ParserFunction] = {
        "nmap": parse_nmap,
        "nuclei": parse_nuclei_jsonl,
        "zap": parse_zap_json,
        "nikto": parse_nikto_text,
        "whatweb": parse_whatweb,
        "headers": parse_headers_text,
        "generic": parse_generic_notes,
        "notes": parse_generic_notes,
        "csv": parse_custom_csv,
        "burp": parse_burp_simple,
        "tls": parse_tls_output,
        "ssl": parse_tls_output,
    }
    if scanner not in registry:
        raise ValueError(f"Unsupported scanner format: {request.scanner}")
    return registry[scanner](request.source_path, request.asset_hint)


def build_finding(
    *,
    title: str,
    affected_asset: str,
    scanner_source: str,
    raw_source_file: str,
    evidence: list[str] | None = None,
    affected_endpoint: str | None = None,
    affected_port: int | None = None,
    protocol: str | None = None,
    confidence: ConfidenceLevel = ConfidenceLevel.POSSIBLE,
    severity: SeverityLevel = SeverityLevel.INFO,
    cvss_score: float | None = None,
    cwe: str | None = None,
    owasp_category: str | None = None,
    business_impact: str = "Needs manual verification.",
    technical_impact: str = "No technical impact statement available.",
    reproduction_steps_safe: list[str] | None = None,
    remediation: str = "Needs manual review.",
    references: list[str] | None = None,
    false_positive_notes: str | None = None,
    tags: list[str] | None = None,
) -> Finding:
    normalized_asset = normalize_asset(affected_asset)
    normalized_endpoint = normalize_endpoint(affected_endpoint)
    finding_id = make_finding_id(
        title=title,
        asset=normalized_asset,
        endpoint=normalized_endpoint,
        port=affected_port,
        scanner_source=scanner_source,
        raw_source_file=raw_source_file,
    )
    timestamp = utc_now()
    return Finding(
        id=finding_id,
        title=title.strip(),
        affected_asset=normalized_asset,
        affected_endpoint=normalized_endpoint,
        affected_port=affected_port,
        protocol=protocol,
        evidence=evidence or [],
        scanner_source=scanner_source,
        raw_source_file=raw_source_file,
        confidence=confidence,
        severity=severity,
        cvss_score=cvss_score,
        cwe=cwe,
        owasp_category=owasp_category,
        business_impact=business_impact,
        technical_impact=technical_impact,
        reproduction_steps_safe=reproduction_steps_safe or [],
        remediation=remediation,
        references=references or [],
        false_positive_notes=false_positive_notes,
        created_at=timestamp,
        updated_at=timestamp,
        tags=tags or [],
    )


def normalize_asset(value: str | None) -> str:
    if not value:
        return "unknown-asset"
    parsed = urlparse(value)
    if parsed.scheme and parsed.netloc:
        return parsed.netloc
    return value.strip()


def normalize_endpoint(value: str | None) -> str | None:
    if not value:
        return None
    parsed = urlparse(value)
    if parsed.scheme and parsed.netloc:
        path = parsed.path or "/"
        if parsed.query:
            return f"{path}?{parsed.query}"
        return path
    return value.strip()


def split_asset_and_endpoint(value: str | None) -> tuple[str, str | None]:
    if not value:
        return ("unknown-asset", None)
    parsed = urlparse(value)
    if parsed.scheme and parsed.netloc:
        asset = parsed.netloc
        endpoint = parsed.path or "/"
        if parsed.query:
            endpoint = f"{endpoint}?{parsed.query}"
        return (asset, endpoint)
    return (value.strip(), None)


def make_finding_id(
    *,
    title: str,
    asset: str,
    endpoint: str | None,
    port: int | None,
    scanner_source: str,
    raw_source_file: str,
) -> str:
    material = "|".join(
        [
            title.strip().lower(),
            asset.strip().lower(),
            (endpoint or "").strip().lower(),
            str(port or ""),
            scanner_source.lower(),
            raw_source_file,
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:20]
