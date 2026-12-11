"""Severity and confidence helpers."""

from __future__ import annotations

from typing import Literal, cast

Severity = Literal["low", "medium", "high", "critical"]
Confidence = Literal["low", "medium", "high"]

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIDENCE_ORDER = {"low": 1, "medium": 2, "high": 3}


def severity_gte(a: str, b: str) -> bool:
    return SEVERITY_ORDER.get(a.lower(), 0) >= SEVERITY_ORDER.get(b.lower(), 0)


def normalize_severity(value: str) -> Severity:
    v = (value or "low").lower().strip()
    if v in SEVERITY_ORDER:
        return cast(Severity, v)
    return "low"


def normalize_confidence(value: str) -> Confidence:
    v = (value or "low").lower().strip()
    if v in CONFIDENCE_ORDER:
        return cast(Confidence, v)
    return "low"
