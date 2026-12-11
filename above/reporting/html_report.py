"""HTML report export (self-contained, interactive)."""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def _e(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _json_for_script(data: Any) -> str:
    # Prevent </script> injection.
    return json.dumps(data, ensure_ascii=False).replace("</", "<\\/")


def write_html_report(report: dict[str, Any], path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)

    session = report.get("session", {})
    devices = report.get("devices", [])
    findings = report.get("findings", [])
    protocols = report.get("protocols", {})
    vlans = report.get("vlans", {})
    generated_at = report.get("generated_at") or datetime.now(UTC).isoformat()
    version = report.get("above_version", "3.0.0")

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = str(f.get("severity", "low")).lower()
        if sev not in sev_counts:
            sev_counts[sev] = 0
        sev_counts[sev] += 1

    total_packets = report.get("packets", 0)
    ai_summary = report.get("ai_summary") or ""

    # Precompute protocol bars
    max_proto = max([int(v) for v in protocols.values()], default=1)

    title = f"ABOVE 3.0 Security Report — {session.get('name') or session.get('source_path') or session.get('interface') or 'Session'}"

    # Build findings rows HTML
    finding_rows = []
    for f in sorted(findings, key=lambda x: ({"critical":0,"high":1,"medium":2,"low":3}.get(str(x.get("severity","low")).lower(), 9), str(x.get("rule_id") or x.get("rule") or ""))):
        rid = f.get("rule_id") or f.get("rule") or ""
        evidence = f.get("evidence")
        if isinstance(evidence, dict):
            evidence_str = ", ".join(f"{k}={v}" for k, v in list(evidence.items())[:8])
        else:
            evidence_str = str(evidence or "")
        finding_rows.append(
            "<tr class='finding-row' data-severity='{sev}'>"
            "<td><span class='badge sev-{sev}'>{sev}</span></td>"
            "<td>{rule}</td>"
            "<td>{title}</td>"
            "<td>{seg}</td>"
            "<td>{conf}</td>"
            "<td>{occ}</td>"
            "<td>{first}</td>"
            "<td>{last}</td>"
            "<td class='evidence'>{evidence}</td>"
            "</tr>".format(
                sev=_e(str(f.get("severity", "low")).lower()),
                rule=_e(rid),
                title=_e(f.get("title", "")),
                seg=_e(f.get("affected_segment") or ""),
                conf=_e(f.get("confidence", "")),
                occ=_e(f.get("occurrences", 1)),
                first=_e(f.get("first_seen", "")),
                last=_e(f.get("last_seen", "")),
                evidence=_e(evidence_str[:300]),
            )
        )

    device_rows = []
    for d in sorted(devices, key=lambda x: str(x.get("mac") or "")):
        ips = ", ".join((d.get("ips") or [])[:4])
        names = ", ".join((d.get("names") or d.get("hostnames") or [])[:2])
        device_rows.append(
            "<tr>"
            "<td><code>{mac}</code></td>"
            "<td>{vendor}</td>"
            "<td>{ips}</td>"
            "<td>{names}</td>"
            "<td>{dtype}</td>"
            "<td>{trusted}</td>"
            "<td>{risk}</td>"
            "<td>{pkts}</td>"
            "<td>{last}</td>"
            "</tr>".format(
                mac=_e(d.get("mac", "")),
                vendor=_e(d.get("vendor", "")),
                ips=_e(ips),
                names=_e(names),
                dtype=_e(d.get("device_type", "unknown")),
                trusted="yes" if d.get("is_trusted") else "no",
                risk=_e(d.get("risk_score", 0)),
                pkts=_e(d.get("packets", d.get("packet_count", 0))),
                last=_e(d.get("last_seen", "")),
            )
        )

    proto_rows = []
    for proto, count in sorted(protocols.items(), key=lambda x: (-int(x[1]), x[0])):
        pct = (int(count) / max_proto) * 100 if max_proto else 0
        proto_rows.append(
            f"<div class='bar-row'><div class='bar-label'>{_e(proto)}</div>"
            f"<div class='bar-track'><div class='bar-fill' style='width:{pct:.1f}%'></div></div>"
            f"<div class='bar-value'>{int(count)}</div></div>"
        )

    vlan_rows = []
    for vlan, count in sorted(vlans.items(), key=lambda x: int(x[0]) if str(x[0]).isdigit() else str(x[0])):
        vlan_rows.append(f"<tr><td>{_e(vlan)}</td><td>{int(count)}</td></tr>")

    ai_block = ""
    if ai_summary:
        ai_block = f"""
        <section class="panel">
          <h2>AI-Generated Summary</h2>
          <div class="ai-summary">{_e(ai_summary)}</div>
        </section>
        """

    html_doc = (
        f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{_e(title)}</title>
  <style>
    :root {{
      --bg: #0b1220;
      --bg2: #111a2e;
      --panel: #121c31;
      --panel2: #16233d;
      --text: #e6eefc;
      --muted: #9fb0d0;
      --line: #243453;
      --accent: #38d39f;
      --accent2: #4ea1ff;
      --critical: #ff5c7a;
      --high: #ff8a4c;
      --medium: #ffcc66;
      --low: #67d4a4;
      --shadow: 0 8px 24px rgba(0,0,0,.25);
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin:0; font-family: Inter, ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif; background: linear-gradient(180deg, #09101d 0%, #0b1220 100%); color: var(--text); }}
    a {{ color: var(--accent2); }}
    .wrap {{ max-width: 1400px; margin: 0 auto; padding: 24px; }}
    .hero {{ background: linear-gradient(135deg, #12203a 0%, #0f1a2f 60%, #132a2a 100%); border:1px solid var(--line); border-radius: 16px; padding: 28px; box-shadow: var(--shadow); margin-bottom: 20px; }}
    .eyebrow {{ color: var(--accent); font-weight: 700; letter-spacing: .08em; text-transform: uppercase; font-size: 12px; }}
    h1 {{ margin: 8px 0 6px; font-size: 32px; }}
    h2 {{ margin: 0 0 14px; font-size: 20px; }}
    h3 {{ margin: 18px 0 10px; font-size: 16px; color: var(--muted); }}
    .sub {{ color: var(--muted); margin: 0; }}
    .meta {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; margin-top: 18px; }}
    .meta-item {{ background: rgba(255,255,255,.03); border:1px solid var(--line); border-radius: 10px; padding: 10px 12px; }}
    .meta-label {{ color: var(--muted); font-size: 12px; }}
    .meta-value {{ margin-top: 4px; font-weight: 600; word-break: break-word; }}
    .cards {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin: 20px 0; }}
    .card {{ background: var(--panel); border:1px solid var(--line); border-radius: 14px; padding: 16px; box-shadow: var(--shadow); }}
    .card .label {{ color: var(--muted); font-size: 13px; }}
    .card .value {{ font-size: 30px; font-weight: 800; margin-top: 6px; }}
    .card.critical .value {{ color: var(--critical); }}
    .card.high .value {{ color: var(--high); }}
    .card.medium .value {{ color: var(--medium); }}
    .card.low .value {{ color: var(--low); }}
    .grid {{ display:grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 20px; }}
    .panel {{ background: var(--panel); border:1px solid var(--line); border-radius: 14px; padding: 18px; box-shadow: var(--shadow); margin-bottom: 20px; }}
    .bar-row {{ display:grid; grid-template-columns: 140px 1fr 70px; gap: 10px; align-items:center; margin: 8px 0; }}
    .bar-label {{ color: var(--muted); font-size: 13px; overflow:hidden; text-overflow:ellipsis; }}
    .bar-track {{ background: #0c1527; border:1px solid var(--line); border-radius: 999px; height: 12px; overflow:hidden; }}
    .bar-fill {{ height:100%; background: linear-gradient(90deg, var(--accent2), var(--accent)); }}
    .bar-value {{ text-align:right; font-variant-numeric: tabular-nums; color: var(--muted); }}
    table {{ width:100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ padding: 10px 10px; border-bottom: 1px solid var(--line); vertical-align: top; text-align:left; }}
    th {{ color: var(--muted); font-weight: 600; cursor: pointer; position: sticky; top: 0; background: var(--panel); }}
    tr:hover td {{ background: rgba(255,255,255,.02); }}
    .table-wrap {{ overflow:auto; max-height: 520px; border:1px solid var(--line); border-radius: 10px; }}
    .badge {{ display:inline-block; padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
    .sev-critical {{ background: rgba(255,92,122,.18); color: #ff8aa0; }}
    .sev-high {{ background: rgba(255,138,76,.18); color: #ffb07d; }}
    .sev-medium {{ background: rgba(255,204,102,.18); color: #ffd98a; }}
    .sev-low {{ background: rgba(103,212,164,.16); color: #8ee3bf; }}
    .controls {{ display:flex; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }}
    input[type="search"], select {{ background: #0c1527; color: var(--text); border:1px solid var(--line); border-radius: 8px; padding: 10px 12px; }}
    .muted {{ color: var(--muted); }}
    .evidence {{ color: var(--muted); max-width: 340px; word-break: break-word; }}
    .ai-summary {{ white-space: pre-wrap; line-height: 1.55; color: #dce8fb; }}
    .footer {{ color: var(--muted); font-size: 13px; line-height: 1.6; }}
    @media (max-width: 1000px) {{ .grid {{ grid-template-columns: 1fr; }} .bar-row {{ grid-template-columns: 100px 1fr 60px; }} }}
  </style>
</head>
<body>
  <div class="wrap">
    <section class="hero">
      <div class="eyebrow">ABOVE 3.0 — See Beyond the Packets</div>
      <h1>Network Security Report</h1>
      <p class="sub">Passive monitoring summary for authorized defensive analysis.</p>
      <div class="meta">
        <div class="meta-item"><div class="meta-label">Generated</div><div class="meta-value">{_e(generated_at)}</div></div>
        <div class="meta-item"><div class="meta-label">Version</div><div class="meta-value">{_e(version)}</div></div>
        <div class="meta-item"><div class="meta-label">Session</div><div class="meta-value">{_e(session.get('name') or session.get('id') or '')}</div></div>
        <div class="meta-item"><div class="meta-label">Source</div><div class="meta-value">{_e(session.get('source_path') or session.get('interface') or session.get('source_type') or '')}</div></div>
        <div class="meta-item"><div class="meta-label">Time range</div><div class="meta-value">{_e(report.get('first_seen') or '')} → {_e(report.get('last_seen') or '')}</div></div>
        <div class="meta-item"><div class="meta-label">Status</div><div class="meta-value">{_e(session.get('status') or '')}</div></div>
      </div>
    </section>

    <section class="cards">
      <div class="card"><div class="label">Packets analyzed</div><div class="value">{int(total_packets)}</div></div>
      <div class="card"><div class="label">Devices observed</div><div class="value">{len(devices)}</div></div>
      <div class="card"><div class="label">Findings</div><div class="value">{len(findings)}</div></div>
      <div class="card critical"><div class="label">Critical</div><div class="value">{sev_counts.get('critical', 0)}</div></div>
      <div class="card high"><div class="label">High</div><div class="value">{sev_counts.get('high', 0)}</div></div>
      <div class="card medium"><div class="label">Medium</div><div class="value">{sev_counts.get('medium', 0)}</div></div>
      <div class="card low"><div class="label">Low</div><div class="value">{sev_counts.get('low', 0)}</div></div>
    </section>

    {ai_block}

    <div class="grid">
      <section class="panel">
        <h2>Protocol Distribution</h2>
        {''.join(proto_rows) if proto_rows else '<p class="muted">No protocol statistics recorded.</p>'}
      </section>
      <section class="panel">
        <h2>VLAN Summary</h2>
        <div class="table-wrap" style="max-height:320px;">
          <table>
            <thead><tr><th>VLAN</th><th>Packets</th></tr></thead>
            <tbody>{''.join(vlan_rows) if vlan_rows else '<tr><td colspan="2" class="muted">No VLAN tags observed.</td></tr>'}</tbody>
          </table>
        </div>
      </section>
    </div>

    <section class="panel">
      <h2>Security Findings</h2>
      <div class="controls">
        <input type="search" id="findingSearch" placeholder="Filter findings..." oninput="filterFindings()">
        <select id="severityFilter" onchange="filterFindings()">
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
      </div>
      <div class="table-wrap">
        <table id="findingsTable">
          <thead>
            <tr>
              <th>Severity</th><th>Rule</th><th>Title</th><th>Segment</th><th>Confidence</th><th>Count</th><th>First seen</th><th>Last seen</th><th>Evidence</th>
            </tr>
          </thead>
          <tbody>
            {''.join(finding_rows) if finding_rows else '<tr><td colspan="9" class="muted">No security findings recorded.</td></tr>'}
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <h2>Device Inventory</h2>
      <div class="controls">
        <input type="search" id="deviceSearch" placeholder="Filter devices..." oninput="filterDevices()">
      </div>
      <div class="table-wrap">
        <table id="devicesTable">
          <thead>
            <tr>
              <th>MAC</th><th>Vendor</th><th>IPs</th><th>Hostnames</th><th>Type</th><th>Trusted</th><th>Risk</th><th>Packets</th><th>Last seen</th>
            </tr>
          </thead>
          <tbody>
            {''.join(device_rows) if device_rows else '<tr><td colspan="9" class="muted">No devices observed.</td></tr>'}
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel footer">
      <h2>Limitations &amp; Privacy Notice</h2>
      <p><strong>Limitations:</strong> Passive observation only. Findings are evidence-based observations, not proof of compromise. Visibility depends on capture point, traffic, and encryption. Classification is inferred from metadata.</p>
      <p><strong>Privacy:</strong> This report may contain sensitive network metadata (IP/MAC addresses, hostnames, VLANs). Use only for authorized defensive purposes. Store securely and apply retention controls.</p>
      <p><strong>ABOVE 3.0</strong> — See Beyond the Packets. Generated locally.</p>
    </section>
  </div>

  <script>
    function filterFindings() {{
      const q = (document.getElementById('findingSearch').value || '').toLowerCase();
      const sev = (document.getElementById('severityFilter').value || '').toLowerCase();
      document.querySelectorAll('#findingsTable tbody tr.finding-row').forEach(tr => {{
        const text = tr.innerText.toLowerCase();
        const rowSev = (tr.dataset.severity || '').toLowerCase();
        const okQ = !q || text.includes(q);
        const okSev = !sev || rowSev === sev;
        tr.style.display = (okQ && okSev) ? '' : 'none';
      }});
    }}
    function filterDevices() {{
      const q = (document.getElementById('deviceSearch').value || '').toLowerCase();
      document.querySelectorAll('#devicesTable tbody tr').forEach(tr => {{
        const text = tr.innerText.toLowerCase();
        tr.style.display = (!q || text.includes(q)) ? '' : 'none';
      }});
    }}
  </script>
</body>
</html>
"""
    )
    p.write_text(html_doc, encoding="utf-8")
