"""PDF report export using ReportLab."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
    KeepTogether,
    ListFlowable,
    ListItem,
)
from reportlab.platypus import PageBreak
from reportlab.lib.enums import TA_CENTER


SEVERITY_COLORS = {
    "critical": colors.HexColor("#d6455d"),
    "high": colors.HexColor("#e07a3f"),
    "medium": colors.HexColor("#d4a017"),
    "low": colors.HexColor("#3aa76d"),
}


def _p(text: Any, style: ParagraphStyle) -> Paragraph:
    # Escape basic XML chars for reportlab Paragraph.
    s = str(text if text is not None else "")
    s = (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )
    return Paragraph(s, style)


def _small(text: Any, styles: dict[str, ParagraphStyle]) -> Paragraph:
    return _p(text, styles["Small"])


def write_pdf_report(report: dict[str, Any], path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)

    doc = SimpleDocTemplate(
        str(p),
        pagesize=A4,
        leftMargin=1.6 * cm,
        rightMargin=1.6 * cm,
        topMargin=1.5 * cm,
        bottomMargin=1.5 * cm,
        title="ABOVE 3.0 Security Report",
        author="ABOVE 3.0",
    )

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], fontSize=22, leading=26, alignment=TA_CENTER, spaceAfter=12, textColor=colors.HexColor("#143a5a")))
    styles.add(ParagraphStyle(name="Subtle", parent=styles["Normal"], fontSize=9, leading=12, textColor=colors.HexColor("#555555"), spaceAfter=6))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], fontSize=13, leading=16, textColor=colors.HexColor("#143a5a"), spaceBefore=8, spaceAfter=6))
    styles.add(ParagraphStyle(name="Small", parent=styles["Normal"], fontSize=8, leading=10))
    styles.add(ParagraphStyle(name="BodySmall", parent=styles["Normal"], fontSize=9, leading=12))
    styles.add(ParagraphStyle(name="Cell", parent=styles["Normal"], fontSize=7.5, leading=9))
    styles.add(ParagraphStyle(name="CellHeader", parent=styles["Normal"], fontSize=7.5, leading=9, textColor=colors.white, fontName="Helvetica-Bold"))

    story: list[Any] = []
    session = report.get("session", {})
    findings = report.get("findings", [])
    devices = report.get("devices", [])
    protocols = report.get("protocols", {})
    vlans = report.get("vlans", {})
    generated_at = report.get("generated_at") or datetime.now(timezone.utc).isoformat()

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = str(f.get("severity", "low")).lower()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    # Header
    story.append(_p("ABOVE 3.0 — Network Security Report", styles["ReportTitle"]))
    story.append(_p("See Beyond the Packets. Passive monitoring for authorized defensive security analysis.", styles["Subtle"]))
    story.append(Spacer(1, 0.2 * cm))

    meta_rows = [
        ["Generated at", str(generated_at)],
        ["Version", str(report.get("above_version", "3.0.0"))],
        ["Session", str(session.get("name") or session.get("id") or "")],
        ["Source type", str(session.get("source_type") or "")],
        ["Source", str(session.get("source_path") or session.get("interface") or "")],
        ["Time range", f"{report.get('first_seen') or ''}  →  {report.get('last_seen') or ''}"],
        ["Packets analyzed", str(report.get("packets", 0))],
        ["Devices observed", str(len(devices))],
        ["Findings", str(len(findings))],
    ]
    if report.get("anonymized"):
        meta_rows.append(["Anonymized", "Yes"])

    mt = Table([[ _p(k, styles["BodySmall"]), _p(v, styles["BodySmall"]) ] for k, v in meta_rows], colWidths=[4.2*cm, 12.5*cm])
    mt.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (0,-1), colors.HexColor("#f3f6fa")),
        ("BOX", (0,0), (-1,-1), 0.5, colors.HexColor("#cfd8e3")),
        ("INNERGRID", (0,0), (-1,-1), 0.25, colors.HexColor("#d9e2ee")),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("PADDING", (0,0), (-1,-1), 4),
    ]))
    story.append(mt)
    story.append(Spacer(1, 0.3 * cm))

    # Executive summary
    story.append(_p("Executive Summary", styles["Section"]))
    summary_text = (
        f"ABOVE 3.0 analyzed {report.get('packets', 0)} packets and observed {len(devices)} devices. "
        f"The analysis recorded {len(findings)} security finding(s): "
        f"{sev_counts.get('critical',0)} critical, {sev_counts.get('high',0)} high, "
        f"{sev_counts.get('medium',0)} medium, {sev_counts.get('low',0)} low. "
        "Findings are evidence-based passive observations and should be validated in context."
    )
    story.append(_p(summary_text, styles["BodySmall"]))

    ai_summary = report.get("ai_summary")
    if ai_summary:
        story.append(Spacer(1, 0.2 * cm))
        story.append(_p("AI-Generated Summary", styles["Section"]))
        story.append(_p(str(ai_summary), styles["BodySmall"]))

    # Severity distribution
    story.append(_p("Severity Distribution", styles["Section"]))
    sev_rows = [["Severity", "Count"]]
    for sev in ["critical", "high", "medium", "low"]:
        sev_rows.append([sev.capitalize(), str(sev_counts.get(sev, 0))])
    st = Table(sev_rows, colWidths=[5*cm, 2.5*cm])
    st.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#143a5a")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#f7f9fc")]),
        ("BOX", (0,0), (-1,-1), 0.5, colors.HexColor("#cfd8e3")),
        ("INNERGRID", (0,0), (-1,-1), 0.25, colors.HexColor("#d9e2ee")),
        ("PADDING", (0,0), (-1,-1), 4),
    ]))
    story.append(st)

    # Protocol distribution
    story.append(_p("Protocol Distribution", styles["Section"]))
    if protocols:
        proto_rows = [["Protocol", "Packets"]]
        for proto, count in sorted(protocols.items(), key=lambda x: (-int(x[1]), x[0]))[:20]:
            proto_rows.append([str(proto), str(int(count))])
        pt = Table([[_p(c, styles["CellHeader"]) for c in proto_rows[0]]] + [[_p(r[0], styles["Cell"]), _p(r[1], styles["Cell"])] for r in proto_rows[1:]],
                   colWidths=[8*cm, 2.5*cm])
        pt.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#143a5a")),
            ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#f7f9fc")]),
            ("BOX", (0,0), (-1,-1), 0.5, colors.HexColor("#cfd8e3")),
            ("INNERGRID", (0,0), (-1,-1), 0.25, colors.HexColor("#d9e2ee")),
            ("PADDING", (0,0), (-1,-1), 3),
        ]))
        story.append(pt)
    else:
        story.append(_p("No protocol statistics recorded.", styles["BodySmall"]))

    # VLAN summary
    story.append(_p("VLAN Summary", styles["Section"]))
    if vlans:
        vlan_rows = [["VLAN", "Packets"]]
        for vlan, count in sorted(vlans.items(), key=lambda x: int(x[0]) if str(x[0]).isdigit() else str(x[0])):
            vlan_rows.append([str(vlan), str(int(count))])
        vt = Table([[_p(c, styles["CellHeader"]) for c in vlan_rows[0]]] + [[_p(r[0], styles["Cell"]), _p(r[1], styles["Cell"])] for r in vlan_rows[1:]],
                   colWidths=[3*cm, 2.5*cm])
        vt.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#143a5a")),
            ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#f7f9fc")]),
            ("BOX", (0,0), (-1,-1), 0.5, colors.HexColor("#cfd8e3")),
            ("INNERGRID", (0,0), (-1,-1), 0.25, colors.HexColor("#d9e2ee")),
            ("PADDING", (0,0), (-1,-1), 3),
        ]))
        story.append(vt)
    else:
        story.append(_p("No VLAN tags observed.", styles["BodySmall"]))

    # Devices
    story.append(_p("Device Inventory", styles["Section"]))
    if devices:
        dev_header = ["MAC", "Vendor", "IP(s)", "Type", "Risk", "Packets"]
        dev_rows = [[_p(h, styles["CellHeader"]) for h in dev_header]]
        for d in devices[:200]:
            ips = ", ".join((d.get("ips") or [])[:2])
            dev_rows.append([
                _p(d.get("mac", ""), styles["Cell"]),
                _p(d.get("vendor", ""), styles["Cell"]),
                _p(ips, styles["Cell"]),
                _p(d.get("device_type", "unknown"), styles["Cell"]),
                _p(d.get("risk_score", 0), styles["Cell"]),
                _p(d.get("packets", d.get("packet_count", 0)), styles["Cell"]),
            ])
        dt = Table(dev_rows, colWidths=[3.0*cm, 3.4*cm, 3.2*cm, 2.8*cm, 1.2*cm, 1.5*cm], repeatRows=1)
        dt.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#143a5a")),
            ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#f7f9fc")]),
            ("BOX", (0,0), (-1,-1), 0.5, colors.HexColor("#cfd8e3")),
            ("INNERGRID", (0,0), (-1,-1), 0.25, colors.HexColor("#d9e2ee")),
            ("PADDING", (0,0), (-1,-1), 3),
            ("VALIGN", (0,0), (-1,-1), "TOP"),
        ]))
        story.append(dt)
        if len(devices) > 200:
            story.append(_p(f"Showing first 200 of {len(devices)} devices.", styles["Small"]))
    else:
        story.append(_p("No devices observed.", styles["BodySmall"]))

    # Findings
    story.append(_p("Security Findings", styles["Section"]))
    if findings:
        # Summary table
        f_header = ["Severity", "Rule", "Title", "Segment", "Count"]
        f_rows = [[_p(h, styles["CellHeader"]) for h in f_header]]
        for f in sorted(findings, key=lambda x: ({"critical":0,"high":1,"medium":2,"low":3}.get(str(x.get("severity","low")).lower(), 9))):
            f_rows.append([
                _p(str(f.get("severity", "")).upper(), styles["Cell"]),
                _p(f.get("rule_id") or f.get("rule") or "", styles["Cell"]),
                _p(f.get("title", ""), styles["Cell"]),
                _p(f.get("affected_segment") or "", styles["Cell"]),
                _p(f.get("occurrences", 1), styles["Cell"]),
            ])
        ft = Table(f_rows, colWidths=[1.8*cm, 2.8*cm, 6.0*cm, 2.5*cm, 1.2*cm], repeatRows=1)
        ft.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#143a5a")),
            ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#f7f9fc")]),
            ("BOX", (0,0), (-1,-1), 0.5, colors.HexColor("#cfd8e3")),
            ("INNERGRID", (0,0), (-1,-1), 0.25, colors.HexColor("#d9e2ee")),
            ("PADDING", (0,0), (-1,-1), 3),
            ("VALIGN", (0,0), (-1,-1), "TOP"),
        ]))
        # Color severity cells
        for i, f in enumerate(sorted(findings, key=lambda x: ({"critical":0,"high":1,"medium":2,"low":3}.get(str(x.get("severity","low")).lower(), 9))), start=1):
            sev = str(f.get("severity", "low")).lower()
            color = SEVERITY_COLORS.get(sev)
            if color:
                ft.setStyle(TableStyle([("TEXTCOLOR", (0, i), (0, i), color), ("FONTNAME", (0, i), (0, i), "Helvetica-Bold")]))
        story.append(ft)

        story.append(Spacer(1, 0.2 * cm))
        story.append(_p("Finding Details", styles["Section"]))
        for f in findings[:100]:
            detail_lines = []
            detail_lines.append(_p(f"<b>{str(f.get('title',''))}</b>", styles["BodySmall"]))
            detail_lines.append(_p(f"Rule: {f.get('rule_id') or f.get('rule') or ''} | Severity: {f.get('severity','')} | Confidence: {f.get('confidence','')} | Occurrences: {f.get('occurrences',1)}", styles["Small"]))
            detail_lines.append(_p(f"Segment: {f.get('affected_segment') or 'n/a'} | First: {f.get('first_seen','')} | Last: {f.get('last_seen','')}", styles["Small"]))
            if f.get("description"):
                detail_lines.append(_p(f"Description: {f.get('description')}", styles["Small"]))
            evidence = f.get("evidence")
            if evidence:
                detail_lines.append(_p(f"Evidence: {str(evidence)[:800]}", styles["Small"]))
            if f.get("recommended_action") or f.get("mitigation"):
                detail_lines.append(_p(f"Recommended action: {f.get('recommended_action') or f.get('mitigation')}", styles["Small"]))
            if f.get("false_positive_note"):
                detail_lines.append(_p(f"False-positive note: {f.get('false_positive_note')}", styles["Small"]))
            detail_lines.append(Spacer(1, 0.1 * cm))
            story.append(KeepTogether(detail_lines))
    else:
        story.append(_p("No security findings were recorded.", styles["BodySmall"]))

    # Limitations and privacy
    story.append(_p("Analysis Limitations", styles["Section"]))
    limitations = [
        "Passive observation only; visibility depends on the capture point and observed traffic.",
        "Findings are evidence-based observations, not proof of compromise.",
        "Encrypted protocols may limit metadata visibility.",
        "Device classification is inferred from observed behavior and may be incomplete.",
        "Topology relationships are inferred from observed frames and may be partial.",
    ]
    story.append(ListFlowable([ListItem(_p(x, styles["BodySmall"])) for x in limitations], bulletType="bullet", leftIndent=12))

    story.append(_p("Authorization & Privacy Notice", styles["Section"]))
    story.append(_p(
        "This report may contain sensitive network metadata (IP addresses, MAC addresses, hostnames, VLAN identifiers, and traffic patterns). "
        "Use it only for authorized defensive monitoring, incident response, or troubleshooting. "
        "Store securely, restrict access, and follow your organization's retention policy.",
        styles["BodySmall"],
    ))
    story.append(Spacer(1, 0.2 * cm))
    story.append(_p("ABOVE 3.0 — See Beyond the Packets | https://github.com/mrdineshpathro/Above2.0", styles["Subtle"]))

    doc.build(story)
