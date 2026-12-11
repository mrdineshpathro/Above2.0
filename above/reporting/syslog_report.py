"""Syslog-compatible event export (RFC 5424-like line format, one event per line)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SEVERITY_TO_SYSLOG = {
    "critical": 2,  # critical
    "high": 3,      # error
    "medium": 4,    # warning
    "low": 6,       # informational
}


def _escape_sd_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def write_syslog_report(report: dict[str, Any], path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    host = "above"
    app = "above"
    procid = "-"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    lines: list[str] = []
    for finding in report.get("findings", []):
        sev = str(finding.get("severity", "low")).lower()
        prival = 8 * 1 + SEVERITY_TO_SYSLOG.get(sev, 6)  # facility=user(1)
        msg_id = str(finding.get("rule_id") or finding.get("rule") or "finding")
        structured = (
            f'[above@1 rule_id="{_escape_sd_value(msg_id)}" '
            f'severity="{_escape_sd_value(sev)}" '
            f'confidence="{_escape_sd_value(str(finding.get("confidence", "")))}" '
            f'segment="{_escape_sd_value(str(finding.get("affected_segment") or ""))}"]'
        )
        msg = str(finding.get("title") or "Security finding")
        # Sanitize newlines.
        msg = msg.replace("\n", " ").replace("\r", " ")
        line = f"<{prival}>1 {now} {host} {app} {procid} {msg_id} {structured} {msg}"
        lines.append(line)

    # If no findings, emit a summary event.
    if not lines:
        summary = f"ABOVE session summary packets={report.get('packets', 0)} devices={len(report.get('devices', []))} findings=0"
        lines.append(f"<14>1 {now} {host} {app} {procid} session - {summary}")

    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
