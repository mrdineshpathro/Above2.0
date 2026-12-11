"""Markdown report export."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _md_escape(text: Any) -> str:
    s = str(text if text is not None else "")
    return s.replace("|", "\\|").replace("\n", " ").strip()


def write_markdown_report(report: dict[str, Any], path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)

    session = report.get("session", {})
    generated_at = report.get("generated_at") or datetime.now(timezone.utc).isoformat()
    findings = report.get("findings", [])
    devices = report.get("devices", [])

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = str(f.get("severity", "low")).lower()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    lines: list[str] = []
    lines.append("# ABOVE 3.0 Security Report")
    lines.append("")
    lines.append("> See Beyond the Packets. Passive network security monitoring report for authorized environments.")
    lines.append("")
    lines.append("## Report Metadata")
    lines.append("")
    lines.append(f"- **Generated at:** {generated_at}")
    lines.append(f"- **ABOVE version:** {report.get('above_version', '3.0.0')}")
    lines.append(f"- **Schema version:** {report.get('schema_version', '')}")
    if session:
        lines.append(f"- **Session ID:** {session.get('id', '')}")
        lines.append(f"- **Session name:** {session.get('name', '')}")
        lines.append(f"- **Source type:** {session.get('source_type', '')}")
        lines.append(f"- **Source:** {session.get('source_path') or session.get('interface') or ''}")
        lines.append(f"- **Started:** {session.get('started_at', '')}")
        lines.append(f"- **Ended:** {session.get('ended_at', '')}")
        lines.append(f"- **Duration (s):** {session.get('duration_seconds', '')}")
        lines.append(f"- **Status:** {session.get('status', '')}")
    if report.get("anonymized"):
        lines.append("- **Anonymized:** Yes")
    lines.append("")

    lines.append("## Executive Summary")
    lines.append("")
    lines.append(f"- Total packets analyzed: **{report.get('packets', 0)}**")
    lines.append(f"- Devices observed: **{len(devices)}**")
    lines.append(f"- Findings: **{len(findings)}**")
    lines.append(f"- Severity breakdown: critical={sev_counts.get('critical',0)}, high={sev_counts.get('high',0)}, medium={sev_counts.get('medium',0)}, low={sev_counts.get('low',0)}")
    lines.append("")

    ai_summary = report.get("ai_summary")
    if ai_summary:
        lines.append("## AI-Generated Summary")
        lines.append("")
        lines.append(str(ai_summary).strip())
        lines.append("")

    lines.append("## Protocol Distribution")
    lines.append("")
    protocols = report.get("protocols", {})
    if protocols:
        lines.append("| Protocol | Packets |")
        lines.append("|---|---:|")
        for proto, count in sorted(protocols.items(), key=lambda x: (-int(x[1]), x[0])):
            lines.append(f"| {_md_escape(proto)} | {int(count)} |")
    else:
        lines.append("No protocol statistics recorded.")
    lines.append("")

    lines.append("## VLAN Summary")
    lines.append("")
    vlans = report.get("vlans", {})
    if vlans:
        lines.append("| VLAN | Packets |")
        lines.append("|---|---:|")
        for vlan, count in sorted(vlans.items(), key=lambda x: int(x[0]) if str(x[0]).isdigit() else str(x[0])):
            lines.append(f"| {_md_escape(vlan)} | {int(count)} |")
    else:
        lines.append("No VLAN tags observed.")
    lines.append("")

    lines.append("## Device Inventory")
    lines.append("")
    if devices:
        lines.append("| MAC | Vendor | IPs | Type | Trusted | Risk | Packets | First Seen | Last Seen |")
        lines.append("|---|---|---|---|---:|---:|---:|---|---|")
        for d in devices:
            names = d.get("names") or d.get("hostnames") or []
            ip_list = d.get("ips", [])
            ip_text = ", ".join(ip_list[:3])
            if len(ip_list) > 3:
                ip_text += f" (+{len(ip_list)-3})"
            lines.append(
                "| {mac} | {vendor} | {ips} | {dtype} | {trusted} | {risk} | {pkts} | {first} | {last} |".format(
                    mac=_md_escape(d.get("mac", "")),
                    vendor=_md_escape(d.get("vendor", "")),
                    ips=_md_escape(ip_text),
                    dtype=_md_escape(d.get("device_type", "unknown")),
                    trusted="yes" if d.get("is_trusted") else "no",
                    risk=d.get("risk_score", 0),
                    pkts=d.get("packets", d.get("packet_count", 0)),
                    first=_md_escape(d.get("first_seen", "")),
                    last=_md_escape(d.get("last_seen", "")),
                )
            )
    else:
        lines.append("No devices observed.")
    lines.append("")

    lines.append("## Security Findings")
    lines.append("")
    if findings:
        lines.append("| Severity | Rule | Title | Segment | Confidence | Occurrences |")
        lines.append("|---|---|---|---|---|---:|")
        for f in sorted(findings, key=lambda x: ({"critical":0,"high":1,"medium":2,"low":3}.get(str(x.get("severity","low")).lower(), 9), str(x.get("rule_id") or x.get("rule") or ""))):
            lines.append(
                "| {sev} | {rule} | {title} | {seg} | {conf} | {occ} |".format(
                    sev=_md_escape(f.get("severity", "")),
                    rule=_md_escape(f.get("rule_id") or f.get("rule") or ""),
                    title=_md_escape(f.get("title", "")),
                    seg=_md_escape(f.get("affected_segment") or ""),
                    conf=_md_escape(f.get("confidence", "")),
                    occ=f.get("occurrences", 1),
                )
            )
        lines.append("")
        lines.append("### Finding Details")
        lines.append("")
        for f in findings:
            rid = f.get("rule_id") or f.get("rule") or "finding"
            lines.append(f"#### { _md_escape(f.get('title', rid)) }")
            lines.append("")
            lines.append(f"- **Rule:** {_md_escape(rid)}")
            lines.append(f"- **Severity:** {_md_escape(f.get('severity',''))}")
            lines.append(f"- **Confidence:** {_md_escape(f.get('confidence',''))}")
            lines.append(f"- **Segment:** {_md_escape(f.get('affected_segment') or 'n/a')}")
            lines.append(f"- **First seen:** {_md_escape(f.get('first_seen',''))}")
            lines.append(f"- **Last seen:** {_md_escape(f.get('last_seen',''))}")
            lines.append(f"- **Occurrences:** {f.get('occurrences', 1)}")
            if f.get("description"):
                lines.append(f"- **Description:** {_md_escape(f.get('description'))}")
            evidence = f.get("evidence")
            if evidence:
                lines.append(f"- **Evidence:** {_md_escape(evidence)}")
            if f.get("recommended_action") or f.get("mitigation"):
                lines.append(f"- **Recommended action:** {_md_escape(f.get('recommended_action') or f.get('mitigation'))}")
            if f.get("false_positive_note"):
                lines.append(f"- **False-positive note:** {_md_escape(f.get('false_positive_note'))}")
            lines.append("")
    else:
        lines.append("No security findings were recorded.")
        lines.append("")

    lines.append("## Analysis Limitations")
    lines.append("")
    lines.append("- Passive observation only; results depend on traffic visible to the capture point.")
    lines.append("- Findings are evidence-based observations, not proof of compromise.")
    lines.append("- Encrypted traffic may limit protocol visibility.")
    lines.append("- VLAN and topology visibility depends on mirrored traffic and observed frames.")
    lines.append("- Device classification is inferred from observed metadata and may be incomplete.")
    lines.append("")

    lines.append("## Authorization and Privacy Notice")
    lines.append("")
    lines.append("This report may contain sensitive network metadata (IP addresses, MAC addresses, hostnames, VLANs, protocol behavior). ")
    lines.append("Use only for authorized defensive monitoring, incident response, or network troubleshooting. ")
    lines.append("Store reports securely, apply retention controls, and share on a need-to-know basis.")
    lines.append("")

    p.write_text("\n".join(lines), encoding="utf-8")
