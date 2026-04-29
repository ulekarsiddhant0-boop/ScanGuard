"""Runtime platform checks."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from scanguard.exceptions import ConfigError


def is_kali_linux() -> bool:
    """Return True when the current host is Kali Linux."""

    if sys.platform != "linux":
        return False

    os_release = Path("/etc/os-release")
    if not os_release.exists():
        return False

    values: dict[str, str] = {}
    for line in os_release.read_text(encoding="utf-8", errors="ignore").splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key] = value.strip().strip('"').lower()

    return (
        values.get("id") == "kali"
        or "kali" in values.get("id_like", "")
        or "kali" in values.get("pretty_name", "")
    )


def enforce_kali_linux() -> None:
    """Block regular CLI use outside Kali Linux."""

    if os.getenv("SCANGUARD_ALLOW_NON_KALI") == "1":
        return
    if not is_kali_linux():
        raise ConfigError(
            "ScanGuard is Kali Linux only. Run it on Kali Linux, or set "
            "SCANGUARD_ALLOW_NON_KALI=1 only for local development and tests."
        )
