"""Anonymization helpers for reports and exports."""

from __future__ import annotations

import copy
import hashlib
from typing import Any


def anonymize_ip(value: str) -> str:
    if not value or not isinstance(value, str):
        return value
    if ":" in value:
        h = hashlib.sha256(value.encode("utf-8")).hexdigest()[:10]
        return f"ipv6:{h}"
    parts = value.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.x.x"
    return "ip:redacted"


def anonymize_mac(value: str) -> str:
    if not value or not isinstance(value, str):
        return value
    parts = value.split(":")
    if len(parts) == 6:
        return f"{parts[0]}:{parts[1]}:{parts[2]}:xx:xx:xx"
    h = hashlib.sha256(value.encode("utf-8")).hexdigest()[:10]
    return f"mac:{h}"


def anonymize_report(report: dict[str, Any]) -> dict[str, Any]:
    """Deep-copy and anonymize a report dict."""
    data = copy.deepcopy(report)

    def walk(obj: Any) -> Any:
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                lk = k.lower()
                if lk in {"mac", "src_mac", "dst_mac", "source_mac", "router_mac", "server_mac"}:
                    out[k] = anonymize_mac(v) if isinstance(v, str) else walk(v)
                elif lk in {"ip", "src_ip", "dst_ip", "source_ip", "server_ip", "router_ip", "gateway_ip", "ipv4"}:
                    out[k] = anonymize_ip(v) if isinstance(v, str) else walk(v)
                elif lk in {"ips", "ipv6_addresses", "source_ips"}:
                    out[k] = [anonymize_ip(x) if isinstance(x, str) else walk(x) for x in (v or [])]
                elif lk in {"source_macs", "mac_addresses"}:
                    out[k] = [anonymize_mac(x) if isinstance(x, str) else walk(x) for x in (v or [])]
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

    result = walk(data)
    result["anonymized"] = True
    return result
