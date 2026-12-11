"""Redaction helpers for sensitive values."""

from __future__ import annotations

import re
from typing import Any

# Patterns for common secret-like tokens. Conservative (avoid over-matching normal text).
_PATTERNS = [
    (re.compile(r"(?i)(api[_-]?key\s*[:=]\s*)([^\s,;]+)"), r"\1***REDACTED***"),
    (re.compile(r"(?i)(token\s*[:=]\s*)([^\s,;]+)"), r"\1***REDACTED***"),
    (re.compile(r"(?i)(password\s*[:=]\s*)([^\s,;]+)"), r"\1***REDACTED***"),
    (re.compile(r"(?i)(secret\s*[:=]\s*)([^\s,;]+)"), r"\1***REDACTED***"),
    (re.compile(r"(?i)(community\s*[:=]\s*)([^\s,;]+)"), r"\1***REDACTED***"),
]


def redact_sensitive_text(text: str) -> str:
    """Redact obvious secret-like values from text."""
    if not text:
        return text
    out = str(text)
    for pattern, repl in _PATTERNS:
        out = pattern.sub(repl, out)
    return out


def redact_dict(data: dict[str, Any], *, keys: set[str] | None = None) -> dict[str, Any]:
    """Return a shallow-copied dict with sensitive keys redacted."""
    keys = {k.lower() for k in (keys or {"password", "token", "secret", "api_key", "bot_token", "webhook_url", "community"})}
    out: dict[str, Any] = {}
    for k, v in data.items():
        if k.lower() in keys and v:
            out[k] = "***REDACTED***"
        elif isinstance(v, dict):
            out[k] = redact_dict(v, keys=keys)
        else:
            out[k] = v
    return out
