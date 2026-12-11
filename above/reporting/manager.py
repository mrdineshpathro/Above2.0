"""Report generation orchestration for ABOVE 3.0."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from above.core.logger import get_logger
from above.reporting.csv_report import write_csv_report
from above.reporting.html_report import write_html_report
from above.reporting.json_report import write_json_report
from above.reporting.jsonl_report import write_jsonl_report
from above.reporting.markdown_report import write_markdown_report
from above.reporting.pdf_report import write_pdf_report
from above.reporting.syslog_report import write_syslog_report

logger = get_logger("reporting.manager")

SUPPORTED_FORMATS = {"json", "csv", "html", "pdf", "markdown", "md", "jsonl", "syslog"}


def generate_report(
    report: dict[str, Any],
    output_path: str | Path,
    fmt: str,
    *,
    anonymize: bool = False,
    template_dir: str | Path | None = None,
) -> Path:
    """Generate a report in the requested format."""
    fmt = fmt.lower().strip()
    if fmt == "md":
        fmt = "markdown"
    if fmt not in SUPPORTED_FORMATS:
        raise ValueError(f"Unsupported report format: {fmt}. Supported: {sorted(SUPPORTED_FORMATS)}")

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    payload = anonymize_report(report) if anonymize else report

    if fmt == "json":
        write_json_report(payload, out)
    elif fmt == "csv":
        write_csv_report(payload, out)
    elif fmt == "html":
        write_html_report(payload, out)
    elif fmt == "pdf":
        write_pdf_report(payload, out)
    elif fmt == "markdown":
        write_markdown_report(payload, out)
    elif fmt == "jsonl":
        write_jsonl_report(payload, out)
    elif fmt == "syslog":
        write_syslog_report(payload, out)
    else:
        raise ValueError(f"Unhandled format: {fmt}")

    logger.info("Report written: %s (%s)", out, fmt)
    return out


def anonymize_report(report: dict[str, Any]) -> dict[str, Any]:
    """Return a privacy-anonymized copy of a report.

    Masks MACs and IPs while preserving structure for analysis.
    """
    import copy
    import hashlib

    data = copy.deepcopy(report)

    def mask_ip(value: str) -> str:
        if not value or not isinstance(value, str):
            return value
        if ":" in value:
            # IPv6: keep prefix-ish hint, hash rest.
            h = hashlib.sha256(value.encode()).hexdigest()[:8]
            return f"ipv6:{h}"
        parts = value.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.x.x"
        return "ip:redacted"

    def mask_mac(value: str) -> str:
        if not value or not isinstance(value, str):
            return value
        parts = value.split(":")
        if len(parts) == 6:
            return f"{parts[0]}:{parts[1]}:{parts[2]}:xx:xx:xx"
        h = hashlib.sha256(value.encode()).hexdigest()[:8]
        return f"mac:{h}"

    def walk(obj: Any) -> Any:
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                lk = k.lower()
                if lk in {"mac", "src_mac", "dst_mac", "source_mac", "router_mac", "server_mac"}:
                    out[k] = mask_mac(v) if isinstance(v, str) else walk(v)
                elif lk in {"ip", "src_ip", "dst_ip", "source_ip", "server_ip", "router_ip", "gateway_ip", "address", "ipv4"}:
                    out[k] = mask_ip(v) if isinstance(v, str) else walk(v)
                elif lk in {"ips", "ipv6_addresses", "source_ips"}:
                    out[k] = [mask_ip(x) if isinstance(x, str) else walk(x) for x in (v or [])]
                elif lk in {"source_macs", "mac_addresses"}:
                    out[k] = [mask_mac(x) if isinstance(x, str) else walk(x) for x in (v or [])]
                elif lk in {"hostnames", "names"}:
                    out[k] = ["host:redacted" for _ in (v or [])]
                elif lk in {"dns_qname", "hostname"} and isinstance(v, str):
                    out[k] = "name:redacted"
                else:
                    out[k] = walk(v)
            return out
        if isinstance(obj, list):
            return [walk(x) for x in obj]
        return obj

    anonymized = walk(data)
    anonymized["anonymized"] = True
    anonymized["anonymized_at"] = datetime.now(timezone.utc).isoformat()
    return anonymized
