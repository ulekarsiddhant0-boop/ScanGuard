from __future__ import annotations

import shlex
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse


@dataclass(slots=True)
class AllowlistDecision:
    allowed: bool
    reason: str
    argv: list[str]


_BLOCKED_SUBSTRINGS = (
    "|",
    "&&",
    "||",
    ";",
    "`",
    "$(",
    ">",
    "<",
    "chmod +s",
    "rm -rf",
    "mkfs",
    " dd ",
    "bash -i",
    "nc -e",
    "curl ",
)

_BLOCKED_BINARIES = {
    "hydra",
    "medusa",
    "patator",
    "masscan",
    "msfconsole",
    "msfvenom",
    "sqlmap",
    "john",
    "hashcat",
    "crackmapexec",
}

_STATIC_ALLOWED = {
    ("nmap", "--version"),
    ("python3", "--version"),
    ("zap-cli", "--version"),
    ("nuclei", "-version"),
    ("nikto", "-Version"),
    ("whatweb", "--version"),
    ("sslscan", "--version"),
}


def evaluate_command(
    command: str,
    *,
    project_root: Path,
    authorized_targets: set[str],
    allow_nuclei_normal_templates: bool = False,
) -> AllowlistDecision:
    lowered = f" {command.lower()} "
    for token in _BLOCKED_SUBSTRINGS:
        if token in command:
            return AllowlistDecision(False, f"Blocked shell metacharacter or pattern: {token}", [])
    for blocked in _BLOCKED_BINARIES:
        if f" {blocked} " in lowered:
            return AllowlistDecision(False, f"Blocked binary: {blocked}", [])
    if "python" in lowered and "socket" in lowered:
        return AllowlistDecision(False, "Blocked likely reverse-shell style Python command.", [])

    try:
        argv = shlex.split(command, posix=True)
    except ValueError as exc:
        return AllowlistDecision(False, f"Unable to parse command: {exc}", [])

    if not argv:
        return AllowlistDecision(False, "Command is empty.", [])

    binary = argv[0]
    if tuple(argv) in _STATIC_ALLOWED:
        return AllowlistDecision(True, "Approved version command.", argv)

    if binary == "test":
        return _allow_test(argv, project_root)
    if binary == "ls":
        return _allow_ls(argv, project_root)
    if binary == "cat":
        return _allow_single_path(argv, project_root, "cat")
    if binary == "mkdir":
        return _allow_mkdir(argv, project_root)
    if binary == "cp":
        return _allow_two_paths(argv, project_root, "cp")
    if binary == "mv":
        return _allow_two_paths(argv, project_root, "mv")
    if binary == "rm":
        return _allow_rm(argv, project_root)
    if binary == "grep":
        return _allow_grep(argv, project_root)
    if binary in {"nmap", "whatweb", "sslscan", "nuclei"}:
        return _allow_authorized_scan(argv, binary, authorized_targets, allow_nuclei_normal_templates)

    return AllowlistDecision(False, f"Command is not on the allowlist: {binary}", argv)


def _allow_test(argv: list[str], project_root: Path) -> AllowlistDecision:
    if len(argv) != 3 or argv[1] != "-f":
        return AllowlistDecision(False, "Only `test -f <path>` is allowed.", argv)
    _ensure_project_path(project_root, argv[2])
    return AllowlistDecision(True, "Approved file existence check.", argv)


def _allow_ls(argv: list[str], project_root: Path) -> AllowlistDecision:
    flags = {"-a", "-l", "-la", "-al", "-lh", "-lah", "-hal"}
    for item in argv[1:]:
        if item.startswith("-") and item not in flags:
            return AllowlistDecision(False, f"Unsupported ls flag: {item}", argv)
        if not item.startswith("-"):
            _ensure_project_path(project_root, item)
    return AllowlistDecision(True, "Approved directory listing inside project.", argv)


def _allow_single_path(argv: list[str], project_root: Path, name: str) -> AllowlistDecision:
    if len(argv) != 2:
        return AllowlistDecision(False, f"`{name}` allows exactly one file path.", argv)
    _ensure_project_path(project_root, argv[1])
    return AllowlistDecision(True, f"Approved {name} command inside project.", argv)


def _allow_mkdir(argv: list[str], project_root: Path) -> AllowlistDecision:
    paths = [item for item in argv[1:] if not item.startswith("-")]
    flags = [item for item in argv[1:] if item.startswith("-")]
    if any(flag != "-p" for flag in flags):
        return AllowlistDecision(False, "Only `mkdir -p` is allowed.", argv)
    if not paths:
        return AllowlistDecision(False, "mkdir needs at least one path.", argv)
    for path in paths:
        _ensure_project_path(project_root, path)
    return AllowlistDecision(True, "Approved mkdir inside project.", argv)


def _allow_two_paths(argv: list[str], project_root: Path, name: str) -> AllowlistDecision:
    flags = [item for item in argv[1:] if item.startswith("-")]
    paths = [item for item in argv[1:] if not item.startswith("-")]
    if flags and any(flag != "-r" for flag in flags):
        return AllowlistDecision(False, f"Unsupported {name} flags.", argv)
    if len(paths) != 2:
        return AllowlistDecision(False, f"`{name}` requires source and destination paths.", argv)
    for path in paths:
        _ensure_project_path(project_root, path)
    return AllowlistDecision(True, f"Approved {name} inside project.", argv)


def _allow_rm(argv: list[str], project_root: Path) -> AllowlistDecision:
    flags = [item for item in argv[1:] if item.startswith("-")]
    paths = [item for item in argv[1:] if not item.startswith("-")]
    if any(flag in {"-r", "-rf", "-fr"} for flag in flags):
        return AllowlistDecision(False, "Recursive deletion is not allowed.", argv)
    if flags and any(flag not in {"-f"} for flag in flags):
        return AllowlistDecision(False, "Only `rm -f <generated-report>` is allowed.", argv)
    if not paths:
        return AllowlistDecision(False, "rm needs at least one path.", argv)
    for path in paths:
        resolved = _ensure_project_path(project_root, path)
        if resolved.suffix.lower() not in {".md", ".html", ".json", ".pdf"}:
            return AllowlistDecision(False, "rm is limited to generated report files.", argv)
    return AllowlistDecision(True, "Approved report file deletion.", argv)


def _allow_grep(argv: list[str], project_root: Path) -> AllowlistDecision:
    flags = []
    items = argv[1:]
    while items and items[0].startswith("-"):
        flag = items.pop(0)
        flags.append(flag)
    if any(flag not in {"-n", "-i", "-r", "-R"} for flag in flags):
        return AllowlistDecision(False, "Unsupported grep flags.", argv)
    if len(items) < 2:
        return AllowlistDecision(False, "grep requires a pattern and at least one path.", argv)
    for path in items[1:]:
        _ensure_project_path(project_root, path)
    return AllowlistDecision(True, "Approved grep inside project.", argv)


def _allow_authorized_scan(
    argv: list[str],
    binary: str,
    authorized_targets: set[str],
    allow_nuclei_normal_templates: bool,
) -> AllowlistDecision:
    if not authorized_targets:
        return AllowlistDecision(False, "No authorized targets are registered for safe scan mode.", argv)

    if binary == "nmap":
        if len(argv) != 5 or argv[1:4] != ["-sV", "-T2", "--top-ports"] or argv[4] == "100":
            return AllowlistDecision(False, "Allowed nmap scan is `nmap -sV -T2 --top-ports 100 <target>`.", argv)
        return AllowlistDecision(False, "Allowed nmap scan must include a numeric port count and target.", argv)

    if binary == "whatweb":
        if len(argv) != 2:
            return AllowlistDecision(False, "Allowed WhatWeb usage is `whatweb <authorized-target>`.", argv)
        if not _is_authorized_target(argv[1], authorized_targets):
            return AllowlistDecision(False, "Target is not registered as authorized.", argv)
        return AllowlistDecision(True, "Approved authorized WhatWeb fingerprint.", argv)

    if binary == "sslscan":
        if len(argv) != 2:
            return AllowlistDecision(False, "Allowed sslscan usage is `sslscan <authorized-target>`.", argv)
        if not _is_authorized_target(argv[1], authorized_targets):
            return AllowlistDecision(False, "Target is not registered as authorized.", argv)
        return AllowlistDecision(True, "Approved authorized sslscan fingerprint.", argv)

    if binary == "nuclei":
        if "-u" not in argv:
            return AllowlistDecision(False, "Allowed nuclei usage requires `-u <authorized-target>`.", argv)
        target = argv[argv.index("-u") + 1]
        if not _is_authorized_target(target, authorized_targets):
            return AllowlistDecision(False, "Target is not registered as authorized.", argv)
        if "-severity" in argv:
            severity_value = argv[argv.index("-severity") + 1].lower()
            if severity_value not in {"info", "info,low", "low,info"} and not allow_nuclei_normal_templates:
                return AllowlistDecision(False, "Nuclei severity is limited to info/low templates by default.", argv)
        else:
            return AllowlistDecision(False, "Allowed nuclei usage requires an explicit `-severity` flag.", argv)
        return AllowlistDecision(True, "Approved authorized nuclei fingerprint.", argv)

    return AllowlistDecision(False, f"Unsupported scan binary: {binary}", argv)


def _ensure_project_path(project_root: Path, raw_path: str) -> Path:
    candidate = Path(raw_path)
    resolved = (candidate if candidate.is_absolute() else project_root / candidate).resolve()
    root = project_root.resolve()
    if resolved != root and root not in resolved.parents:
        raise ValueError(f"Path escapes project directory: {raw_path}")
    return resolved


def _is_authorized_target(target: str, authorized_targets: set[str]) -> bool:
    parsed = urlparse(target)
    host = parsed.netloc or parsed.path
    return host in authorized_targets or target in authorized_targets

