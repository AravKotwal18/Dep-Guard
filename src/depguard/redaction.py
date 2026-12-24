"""Safe redaction utilities so full secret values are never exposed in outputs."""

from __future__ import annotations

import re

_CONN_CRED_RE = re.compile(r"^([a-zA-Z0-9+]+://[^:/@\s]+:)([^@\s]+)(@.+)$")


def redact_secret(value: str, *, rule_id: str | None = None) -> str:
    """Redact a detected secret value while preserving minimal identifying context.

    - Connection strings keep scheme, username, and host while masking password.
    - Private-key headers preserve the PEM header label only (no key material).
    - Tokens/keys/passwords mask the middle characters and never return full text.
    """
    stripped = value.strip()
    if not stripped:
        return "[REDACTED]"

    if rule_id == "SEC003" or stripped.startswith("-----BEGIN "):
        return "[REDACTED PRIVATE KEY HEADER]"

    conn_match = _CONN_CRED_RE.match(stripped)
    if conn_match is not None:
        return f"{conn_match.group(1)}***{conn_match.group(3)}"

    length = len(stripped)
    if length <= 8:
        return "***"
    if length <= 14:
        return f"{stripped[:2]}***{stripped[-2:]}"
    return f"{stripped[:4]}...{stripped[-3:]} (redacted, len={length})"
