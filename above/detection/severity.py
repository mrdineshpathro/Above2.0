"""Severity and confidence helpers."""

from __future__ import annotations

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIDENCE_ORDER = {"low": 1, "medium": 2, "high": 3}


def severity_gte(a: str, b: str) -> bool:
    return SEVERITY_ORDER.get(a.lower(), 0) >= SEVERITY_ORDER.get(b.lower(), 0)


def normalize_severity(value: str) -> str:
    v = (value or "low").lower().strip()
    return v if v in SEVERITY_ORDER else "low"


def normalize_confidence(value: str) -> str:
    v = (value or "low").lower().strip()
    return v if v in CONFIDENCE_ORDER else "low"
