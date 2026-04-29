from __future__ import annotations

import re
from pathlib import Path

from defusedxml.ElementTree import parse as safe_xml_parse

from vulnreport.models import ConfidenceLevel, SeverityLevel
from vulnreport.parsers import build_finding, load_text


def parse_nmap(source_path: Path, asset_hint: str | None = None) -> list:
    content = load_text(source_path)
    if source_path.suffix.lower() == ".xml" or content.lstrip().startswith("<?xml"):
        return parse_nmap_xml(source_path, asset_hint)
    return parse_nmap_text(source_path, asset_hint)


def parse_nmap_xml(source_path: Path, asset_hint: str | None = None) -> list:
    findings = []
    tree = safe_xml_parse(source_path)
    root = tree.getroot()

    for host in root.findall("host"):
        if host.findtext("status[@state='up']") is None and host.find("status[@state='up']") is None:
            continue
        address = host.find("address")
        hostname = host.find("hostnames/hostname")
        asset = asset_hint or (hostname.get("name") if hostname is not None else None) or (
            address.get("addr") if address is not None else "unknown-asset"
        )
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            port_id = int(port.get("portid", "0"))
            protocol = port.get("protocol")
            service = port.find("service")
            service_name = service.get("name", "unknown") if service is not None else "unknown"
            product = service.get("product") if service is not None else None
            version = service.get("version") if service is not None else None
            title = f"Open {service_name.upper()} Service"
            evidence = [f"Port {port_id}/{protocol} reported open by Nmap."]
            if product:
                banner = f"Service product: {product}"
                if version:
                    banner = f"{banner} {version}"
                evidence.append(banner)
            findings.append(
                build_finding(
                    title=title,
                    affected_asset=asset,
                    scanner_source="nmap",
                    raw_source_file=str(source_path),
                    evidence=evidence,
                    affected_port=port_id,
                    protocol=service_name,
                    confidence=ConfidenceLevel.LIKELY,
                    severity=SeverityLevel.INFO,
                    business_impact="An exposed service increases attack surface and may expose outdated components.",
                    technical_impact="The service responds on the network and should be reviewed for necessity and patch level.",
                    reproduction_steps_safe=[
                        f"Confirm the banner using an approved version command or a safe service fingerprint against port {port_id}.",
                    ],
                    remediation="Disable unnecessary services and harden or patch required services.",
                )
            )

            version_blob = " ".join(part for part in (product, version) if part).lower()
            if "php" in version_blob and re.search(r"php[/ ]5\.", version_blob):
                findings.append(
                    build_finding(
                        title="PHP EOL Version Exposure",
                        affected_asset=asset,
                        scanner_source="nmap",
                        raw_source_file=str(source_path),
                        evidence=[
                            f"Nmap service detection exposed version details on port {port_id}: {version_blob}",
                            "PHP 5.x is end-of-life and no longer receives security fixes.",
                        ],
                        affected_port=port_id,
                        protocol=service_name,
                        confidence=ConfidenceLevel.LIKELY,
                        severity=SeverityLevel.MEDIUM,
                        business_impact="End-of-life runtimes increase the likelihood of unpatched vulnerabilities.",
                        technical_impact="The banner suggests an unsupported PHP branch is exposed to the network.",
                        reproduction_steps_safe=[
                            "Validate the runtime version from approved maintenance records or safe response headers.",
                        ],
                        remediation="Upgrade PHP to a supported branch and remove version disclosures where possible.",
                        tags=["php", "eol"],
                    )
                )

            for script in port.findall("script"):
                script_id = script.get("id", "nse-script")
                output = script.get("output", "").strip()
                if not output:
                    continue
                findings.append(
                    build_finding(
                        title=f"Nmap NSE Output: {script_id}",
                        affected_asset=asset,
                        scanner_source="nmap",
                        raw_source_file=str(source_path),
                        evidence=[output],
                        affected_port=port_id,
                        protocol=service_name,
                        confidence=ConfidenceLevel.POSSIBLE,
                        severity=SeverityLevel.INFO,
                        business_impact="Script output may reveal configuration details that need manual review.",
                        technical_impact="NSE script output contained additional service metadata.",
                        reproduction_steps_safe=["Review the recorded NSE output manually."],
                        remediation="Validate the configuration details and harden the service if necessary.",
                    )
                )
    return findings


def parse_nmap_text(source_path: Path, asset_hint: str | None = None) -> list:
    findings = []
    content = load_text(source_path)
    asset = asset_hint or "unknown-asset"
    for line in content.splitlines():
        line = line.strip()
        if line.startswith("Nmap scan report for "):
            asset = asset_hint or line.removeprefix("Nmap scan report for ").strip()
            continue
        match = re.match(r"(\d+)/(tcp|udp)\s+open\s+([^\s]+)(?:\s+(.*))?$", line)
        if not match:
            continue
        port_id = int(match.group(1))
        transport = match.group(2)
        service_name = match.group(3)
        banner = match.group(4) or ""
        evidence = [f"Port {port_id}/{transport} reported open by Nmap text output."]
        if banner:
            evidence.append(f"Banner: {banner}")
        findings.append(
            build_finding(
                title=f"Open {service_name.upper()} Service",
                affected_asset=asset,
                scanner_source="nmap",
                raw_source_file=str(source_path),
                evidence=evidence,
                affected_port=port_id,
                protocol=service_name,
                confidence=ConfidenceLevel.LIKELY,
                severity=SeverityLevel.INFO,
                business_impact="An exposed service increases the externally reachable attack surface.",
                technical_impact="The service was observed in an open state in Nmap output.",
                reproduction_steps_safe=[
                    f"Verify service exposure on port {port_id} using a safe version or banner check.",
                ],
                remediation="Disable or restrict unnecessary services and patch required services.",
            )
        )
    return findings

