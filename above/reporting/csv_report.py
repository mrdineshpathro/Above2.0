"""CSV report export.

Security: protects against spreadsheet formula injection by prefixing
dangerous leading characters in untrusted fields.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any


DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        text = ";".join(str(v) for v in value)
    elif isinstance(value, dict):
        # Compact dict rendering for CSV.
        text = ";".join(f"{k}={v}" for k, v in value.items())
    else:
        text = str(value)
    if text and text.startswith(DANGEROUS_PREFIXES):
        return "'" + text
    return text


def write_csv_report(report: dict[str, Any], path: str | Path) -> None:
    """Write device inventory CSV (backward-compatible columns + extra columns)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "mac",
        "vendor",
        "ips",
        "ipv6_addresses",
        "names",
        "device_type",
        "is_trusted",
        "risk_score",
        "protocols",
        "vlans",
        "first_seen",
        "last_seen",
        "packets",
        "bytes_seen",
    ]
    with p.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for device in report.get("devices", []):
            row = dict(device)
            row["ips"] = ";".join(device.get("ips", []))
            row["ipv6_addresses"] = ";".join(device.get("ipv6_addresses", []))
            row["names"] = ";".join(device.get("names") or device.get("hostnames") or [])
            row["protocols"] = ";".join(device.get("protocols", []))
            row["vlans"] = ";".join(str(v) for v in device.get("vlans", []))
            if "packets" not in row and "packet_count" in row:
                row["packets"] = row.get("packet_count", 0)
            writer.writerow({k: _safe_cell(row.get(k, "")) for k in fieldnames})


def write_findings_csv(report: dict[str, Any], path: str | Path) -> None:
    """Write findings CSV."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "id",
        "rule_id",
        "severity",
        "confidence",
        "title",
        "description",
        "affected_segment",
        "source_ips",
        "source_macs",
        "first_seen",
        "last_seen",
        "occurrences",
        "recommended_action",
        "false_positive_note",
    ]
    with p.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for finding in report.get("findings", []):
            row = dict(finding)
            row["rule_id"] = row.get("rule_id") or row.get("rule")
            row["source_ips"] = ";".join(row.get("source_ips", []))
            row["source_macs"] = ";".join(row.get("source_macs", []))
            writer.writerow({k: _safe_cell(row.get(k, "")) for k in fieldnames})
