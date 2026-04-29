"""Nmap XML parser."""

from __future__ import annotations

from pathlib import Path
from xml.etree.ElementTree import ParseError

from defusedxml import ElementTree as DefusedET

from scanguard.constants import RISKY_SERVICES
from scanguard.exceptions import ParserError
from scanguard.models import ConfidenceLevel, Finding, SeverityLevel
from scanguard.parsers.base import BaseParser
from scanguard.utils.hashing import stable_identifier

SECURITY_SCRIPT_KEYWORDS = ("vuln", "vulnerable", "anonymous", "ssl", "smb", "cve", "auth")


class NmapParser(BaseParser):
    """Parse authorized Nmap XML output into normalized findings."""

    parser_type = "nmap"

    def parse(self, file_path: Path) -> list[Finding]:
        try:
            tree = DefusedET.parse(file_path)
        except ParseError as exc:
            raise ParserError(f"Unable to parse Nmap XML file: {file_path}") from exc

        root = tree.getroot()
        findings: list[Finding] = []
        for host in root.findall("host"):
            address = self._address_for(host)
            hostname = self._hostname_for(host)
            asset = hostname or address
            for port in host.findall("./ports/port"):
                state_node = port.find("./state")
                if state_node is None or state_node.attrib.get("state") != "open":
                    continue

                protocol = port.attrib.get("protocol")
                port_id = int(port.attrib.get("portid", "0") or 0)
                service = port.find("./service")
                service_name = (service.attrib.get("name") if service is not None else "") or "unknown"
                product = (service.attrib.get("product") if service is not None else "") or ""
                version = (service.attrib.get("version") if service is not None else "") or ""
                display_service = self._service_display(service_name, product, version)

                findings.append(
                    Finding(
                        id=stable_identifier("nmap-open-port", asset or "", str(port_id), protocol or ""),
                        title=f"Open Port {port_id}/{protocol}",
                        description=(
                            f"Nmap reported port {port_id}/{protocol} open on {asset or 'the target'}"
                            f" with service identification '{display_service}'."
                        ),
                        affected_asset=asset,
                        affected_port=port_id,
                        protocol=protocol,
                        evidence=[
                            f"Nmap reported {port_id}/{protocol} open.",
                            f"Service identification: {display_service}.",
                        ],
                        scanner_source="nmap",
                        raw_source_file=str(file_path),
                        confidence=ConfidenceLevel.CONFIRMED,
                        severity=SeverityLevel.INFO,
                        technical_impact="The service is reachable on the network and may expand the attack surface.",
                        safe_reproduction_summary="Review whether the exposed service is expected and restricted to authorized clients.",
                    )
                )

                risky_service = RISKY_SERVICES.get(service_name.lower())
                if risky_service:
                    title, severity_value = risky_service
                    findings.append(
                        Finding(
                            id=stable_identifier("nmap-risky-service", asset or "", title, str(port_id)),
                            title=title,
                            description=(
                                f"Nmap identified a potentially risky network service ({service_name})"
                                f" exposed on port {port_id}."
                            ),
                            affected_asset=asset,
                            affected_port=port_id,
                            protocol=protocol,
                            evidence=[
                                f"Service name: {service_name}.",
                                f"Port: {port_id}/{protocol}.",
                                f"Detected service banner: {display_service}.",
                            ],
                            scanner_source="nmap",
                            raw_source_file=str(file_path),
                            confidence=ConfidenceLevel.CONFIRMED,
                            severity=SeverityLevel(severity_value),
                            technical_impact=(
                                "Exposed remote administration or file transfer services may increase"
                                " the likelihood of unauthorized access or sensitive data exposure."
                            ),
                            safe_reproduction_summary=(
                                "Validate whether the service is required, scoped to trusted networks,"
                                " and protected by strong authentication."
                            ),
                        )
                    )

                if product or version:
                    findings.append(
                        Finding(
                            id=stable_identifier(
                                "nmap-service-version",
                                asset or "",
                                service_name,
                                product,
                                version,
                                str(port_id),
                            ),
                            title="Service Version Disclosure",
                            description=(
                                f"Nmap identified service version details for {service_name} on port {port_id}."
                            ),
                            affected_asset=asset,
                            affected_port=port_id,
                            protocol=protocol,
                            evidence=[f"Detected service banner: {display_service}."],
                            scanner_source="nmap",
                            raw_source_file=str(file_path),
                            confidence=ConfidenceLevel.CONFIRMED,
                            severity=SeverityLevel.LOW,
                            technical_impact=(
                                "Service version disclosure may help an attacker identify known"
                                " weaknesses or unsupported software."
                            ),
                            safe_reproduction_summary="Review whether service banners can be reduced without affecting operations.",
                        )
                    )

                for script in port.findall("./script"):
                    script_id = script.attrib.get("id", "unknown-script")
                    output = script.attrib.get("output", "").strip()
                    if not output:
                        continue
                    lowered = f"{script_id} {output}".lower()
                    if not any(keyword in lowered for keyword in SECURITY_SCRIPT_KEYWORDS):
                        continue

                    findings.append(
                        Finding(
                            id=stable_identifier(
                                "nmap-script",
                                asset or "",
                                script_id,
                                output,
                                str(port_id),
                            ),
                            title=f"Nmap Script Result: {script_id}",
                            description=(
                                f"An Nmap NSE script returned potentially security-relevant output for"
                                f" {service_name} on port {port_id}."
                            ),
                            affected_asset=asset,
                            affected_port=port_id,
                            protocol=protocol,
                            evidence=[f"NSE {script_id}: {output}"],
                            scanner_source="nmap",
                            raw_source_file=str(file_path),
                            confidence=ConfidenceLevel.LIKELY,
                            severity=self._severity_for_script(output),
                            technical_impact=(
                                "The script output suggests a configuration or exposure that should be"
                                " reviewed manually before prioritization."
                            ),
                            safe_reproduction_summary=(
                                "Re-run the same approved script or inspect the relevant service configuration"
                                " to confirm the reported condition."
                            ),
                        )
                    )

        return findings

    @staticmethod
    def _address_for(host: object) -> str | None:
        address = host.find("./address")
        return address.attrib.get("addr") if address is not None else None

    @staticmethod
    def _hostname_for(host: object) -> str | None:
        hostname = host.find("./hostnames/hostname")
        return hostname.attrib.get("name") if hostname is not None else None

    @staticmethod
    def _service_display(service_name: str, product: str, version: str) -> str:
        parts = [part for part in (service_name, product, version) if part]
        return " ".join(parts) if parts else "unknown service"

    @staticmethod
    def _severity_for_script(output: str) -> SeverityLevel:
        lowered = output.lower()
        if "anonymous" in lowered or "smbv1" in lowered or "weak" in lowered:
            return SeverityLevel.MEDIUM
        if "vulnerable" in lowered or "cve" in lowered:
            return SeverityLevel.HIGH
        return SeverityLevel.LOW
