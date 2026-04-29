from __future__ import annotations

from collections.abc import Mapping

_CWE_TO_OWASP: Mapping[str, str] = {
    "CWE-79": "A03:2021 - Injection",
    "CWE-89": "A03:2021 - Injection",
    "CWE-22": "A01:2021 - Broken Access Control",
    "CWE-200": "A01:2021 - Broken Access Control",
    "CWE-319": "A02:2021 - Cryptographic Failures",
    "CWE-327": "A02:2021 - Cryptographic Failures",
    "CWE-601": "A10:2021 - Server-Side Request Forgery",
    "CWE-352": "A01:2021 - Broken Access Control",
    "CWE-918": "A10:2021 - Server-Side Request Forgery",
}


def cwe_to_owasp(cwe: str | None) -> str | None:
    if not cwe:
        return None
    return _CWE_TO_OWASP.get(cwe.upper())

