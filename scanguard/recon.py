"""Kali recon orchestration helpers."""

from __future__ import annotations

import ipaddress
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from scanguard.exceptions import ConfigError

HOSTNAME_PATTERN = re.compile(r"^[A-Za-z0-9.-]+$")
DEFAULT_WORDLISTS = (
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
)


@dataclass(frozen=True)
class ReconTarget:
    """Normalized target values for host and web tools."""

    raw: str
    host: str
    web_url: str


@dataclass(frozen=True)
class ToolRun:
    """Result for one external tool invocation."""

    name: str
    status: str
    output_path: Path | None
    log_path: Path | None
    command: str
    exit_code: int | None = None
    note: str | None = None


def normalize_recon_target(raw_target: str, default_scheme: str = "https") -> ReconTarget:
    """Validate and normalize a single host, IP, or URL target."""

    target = raw_target.strip()
    if not target or any(char.isspace() for char in target):
        raise ConfigError("Target must be a single host, IP address, or http(s) URL.")

    if "://" in target:
        parsed = urlparse(target)
        if parsed.scheme not in {"http", "https"}:
            raise ConfigError("Only http and https URLs are supported for recon.")
        host = parsed.hostname or ""
        web_url = target.rstrip("/")
    else:
        host = target.rsplit(":", 1)[0] if target.count(":") == 1 else target
        web_url = f"{default_scheme}://{target}".rstrip("/")

    if "/" in host or not host:
        raise ConfigError("Use a single host or URL, not a path-like target.")
    if not _is_valid_host(host):
        raise ConfigError("Target host contains unsupported characters.")
    return ReconTarget(raw=target, host=host, web_url=web_url)


def create_recon_dir(project_root: Path) -> Path:
    """Create a run-specific directory for raw recon output."""

    from datetime import datetime, timezone

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    run_dir = project_root / ".scanguard" / "evidence" / f"recon_{stamp}"
    run_dir.mkdir(parents=True, exist_ok=False)
    return run_dir


def run_recon_tools(target: ReconTarget, output_dir: Path, timeout: int = 900) -> list[ToolRun]:
    """Run the standard Kali recon sequence one tool after another."""

    runs: list[ToolRun] = []
    runs.append(
        _run_if_available(
            "nmap",
            ["nmap", "-sV", "-sC", "-oX", str(output_dir / "nmap.xml"), target.host],
            output_dir / "nmap.xml",
            output_dir / "nmap.log",
            timeout,
        )
    )
    runs.append(
        _run_if_available(
            "whatweb",
            ["whatweb", "--log-json", str(output_dir / "whatweb.json"), target.web_url],
            output_dir / "whatweb.json",
            output_dir / "whatweb.log",
            timeout,
        )
    )
    runs.append(
        _run_if_available(
            "nikto",
            ["nikto", "-host", target.web_url, "-output", str(output_dir / "nikto.txt"), "-Format", "txt"],
            output_dir / "nikto.txt",
            output_dir / "nikto.log",
            timeout,
        )
    )
    runs.append(
        _run_if_available(
            "nuclei",
            ["nuclei", "-u", target.web_url, "-jsonl", "-o", str(output_dir / "nuclei.jsonl")],
            output_dir / "nuclei.jsonl",
            output_dir / "nuclei.log",
            timeout,
        )
    )
    runs.append(
        _run_if_available(
            "curl",
            ["curl", "-k", "-L", "-I", "--max-time", "20", target.web_url],
            output_dir / "headers.txt",
            output_dir / "curl.log",
            timeout,
            capture_stdout=True,
        )
    )
    return runs


def run_investigation_tools(target: ReconTarget, output_dir: Path, timeout: int = 1200) -> list[ToolRun]:
    """Run optional safe follow-up enumeration and template checks."""

    runs: list[ToolRun] = []
    wordlist = _first_existing_wordlist()

    if wordlist and shutil.which("gobuster"):
        runs.append(
            _run_if_available(
                "gobuster",
                ["gobuster", "dir", "-u", target.web_url, "-w", wordlist, "-o", str(output_dir / "gobuster.txt"), "-q"],
                output_dir / "gobuster.txt",
                output_dir / "gobuster.log",
                timeout,
            )
        )
    elif wordlist and shutil.which("feroxbuster"):
        runs.append(
            _run_if_available(
                "feroxbuster",
                ["feroxbuster", "-u", target.web_url, "-w", wordlist, "-o", str(output_dir / "feroxbuster.txt"), "-k", "--no-state"],
                output_dir / "feroxbuster.txt",
                output_dir / "feroxbuster.log",
                timeout,
            )
        )
    else:
        runs.append(
            ToolRun(
                name="path-enumeration",
                status="skipped",
                output_path=None,
                log_path=None,
                command="gobuster or feroxbuster",
                note="Install gobuster or feroxbuster and a common web-content wordlist to enumerate paths.",
            )
        )

    runs.append(
        _run_if_available(
            "nuclei-investigation",
            [
                "nuclei",
                "-u",
                target.web_url,
                "-severity",
                "low,medium,high,critical",
                "-jsonl",
                "-o",
                str(output_dir / "nuclei_investigation.jsonl"),
            ],
            output_dir / "nuclei_investigation.jsonl",
            output_dir / "nuclei_investigation.log",
            timeout,
            executable="nuclei",
        )
    )
    return runs


def _run_if_available(
    name: str,
    command: list[str],
    output_path: Path,
    log_path: Path,
    timeout: int,
    *,
    capture_stdout: bool = False,
    executable: str | None = None,
) -> ToolRun:
    tool_name = executable or command[0]
    display_command = shlex.join(command)
    if shutil.which(tool_name) is None:
        return ToolRun(
            name=name,
            status="skipped",
            output_path=output_path,
            log_path=None,
            command=display_command,
            note=f"{tool_name} is not installed or not on PATH.",
        )

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        _write_log(log_path, display_command, None, exc.stdout or "", exc.stderr or "Timed out.")
        return ToolRun(
            name=name,
            status="timeout",
            output_path=output_path,
            log_path=log_path,
            command=display_command,
            note=f"Timed out after {timeout} seconds.",
        )

    if capture_stdout:
        output_path.write_text(completed.stdout or "", encoding="utf-8")
    _write_log(log_path, display_command, completed.returncode, completed.stdout, completed.stderr)
    status = "ok" if completed.returncode == 0 else "warn"
    return ToolRun(
        name=name,
        status=status,
        output_path=output_path,
        log_path=log_path,
        command=display_command,
        exit_code=completed.returncode,
        note=None if status == "ok" else "Tool exited non-zero; output was still saved when available.",
    )


def _write_log(
    log_path: Path,
    command: str,
    exit_code: int | None,
    stdout: str | bytes | None,
    stderr: str | bytes | None,
) -> None:
    if isinstance(stdout, bytes):
        stdout = stdout.decode(errors="replace")
    if isinstance(stderr, bytes):
        stderr = stderr.decode(errors="replace")
    log_path.write_text(
        "\n".join(
            [
                f"Command: {command}",
                f"Exit code: {exit_code if exit_code is not None else '(none)'}",
                "",
                "STDOUT:",
                stdout or "",
                "",
                "STDERR:",
                stderr or "",
            ]
        ),
        encoding="utf-8",
    )


def _first_existing_wordlist() -> str | None:
    for path in DEFAULT_WORDLISTS:
        if Path(path).exists():
            return path
    return None


def _is_valid_host(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    return bool(HOSTNAME_PATTERN.fullmatch(value)) and "." in value
