"""Terminal dashboard for ABOVE 3.0 (Textual)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from above import __version__
from above.core.logger import get_logger

logger = get_logger("dashboard.terminal")


def _demo_report() -> dict[str, Any]:
    """Synthetic demo data for the dashboard."""
    now = datetime.now(timezone.utc).isoformat()
    return {
        "schema_version": 2,
        "above_version": __version__,
        "generated_at": now,
        "session": {
            "id": "demo-session",
            "name": "Demo Session",
            "source_type": "demo",
            "source_path": None,
            "interface": "eth0",
            "started_at": now,
            "ended_at": now,
            "duration_seconds": 120.0,
            "total_packets": 15420,
            "total_bytes": 2457600,
            "total_devices": 6,
            "total_findings": 4,
            "status": "completed",
        },
        "packets": 15420,
        "first_seen": now,
        "last_seen": now,
        "protocols": {"IPv4": 9000, "TCP": 6200, "UDP": 2800, "ARP": 400, "DNS": 350, "DHCP": 40, "LLDP": 12, "CDP": 8, "STP": 6, "ICMPv6": 20},
        "vlans": {"10": 5200, "20": 3100, "30": 900},
        "devices": [
            {"mac": "00:11:22:33:44:55", "vendor": "Cisco", "ips": ["192.168.10.1"], "ipv6_addresses": [], "names": ["core-sw1"], "device_type": "switch", "is_trusted": True, "risk_score": 15, "protocols": ["LLDP", "CDP", "STP"], "vlans": [10], "packets": 2200, "packet_count": 2200, "first_seen": now, "last_seen": now},
            {"mac": "00:11:22:33:44:66", "vendor": "Dell", "ips": ["192.168.10.50"], "ipv6_addresses": [], "names": ["srv01"], "device_type": "endpoint", "is_trusted": True, "risk_score": 5, "protocols": ["TCP", "DNS"], "vlans": [10], "packets": 5400, "packet_count": 5400, "first_seen": now, "last_seen": now},
            {"mac": "aa:bb:cc:00:11:22", "vendor": "Unknown", "ips": ["192.168.10.99"], "ipv6_addresses": [], "names": [], "device_type": "unknown", "is_trusted": False, "risk_score": 35, "protocols": ["ARP", "DHCP"], "vlans": [10], "packets": 120, "packet_count": 120, "first_seen": now, "last_seen": now},
            {"mac": "00:aa:bb:cc:dd:01", "vendor": "HP", "ips": ["192.168.20.10"], "ipv6_addresses": [], "names": ["printer-1"], "device_type": "endpoint", "is_trusted": True, "risk_score": 10, "protocols": ["TCP", "SNMP"], "vlans": [20], "packets": 800, "packet_count": 800, "first_seen": now, "last_seen": now},
            {"mac": "00:de:ad:be:ef:01", "vendor": "Ubiquiti", "ips": ["192.168.30.1"], "ipv6_addresses": ["fe80::1"], "names": ["ap-1"], "device_type": "network-infrastructure", "is_trusted": True, "risk_score": 10, "protocols": ["LLDP", "ARP"], "vlans": [30], "packets": 400, "packet_count": 400, "first_seen": now, "last_seen": now},
            {"mac": "52:54:00:12:34:56", "vendor": "QEMU", "ips": ["192.168.10.200"], "ipv6_addresses": [], "names": ["test-vm"], "device_type": "endpoint", "is_trusted": False, "risk_score": 20, "protocols": ["TCP", "DNS", "ARP"], "vlans": [10], "packets": 650, "packet_count": 650, "first_seen": now, "last_seen": now},
        ],
        "findings": [
            {"id": "finding-demo-1", "rule_id": "arp-conflict", "severity": "medium", "confidence": "medium", "title": "Multiple MAC addresses observed claiming IPv4 192.168.10.99", "description": "Observed 2 different MAC addresses claiming 192.168.10.99 in vlan:10.", "affected_segment": "vlan:10", "occurrences": 3, "first_seen": now, "last_seen": now, "recommended_action": "Check DHCP leases and static IP assignments.", "false_positive_note": "Legitimate failover can trigger this.", "source_ips": ["192.168.10.99"], "source_macs": ["aa:bb:cc:00:11:22", "aa:bb:cc:00:11:33"]},
            {"id": "finding-demo-2", "rule_id": "cdp-exposure", "severity": "low", "confidence": "high", "title": "CDP infrastructure metadata exposure observed", "description": "A CDP frame was observed.", "affected_segment": "vlan:10", "occurrences": 8, "first_seen": now, "last_seen": now, "recommended_action": "Disable CDP on untrusted ports.", "false_positive_note": "CDP may be intentionally enabled.", "source_ips": ["192.168.10.1"], "source_macs": ["00:11:22:33:44:55"]},
            {"id": "finding-demo-3", "rule_id": "unknown-device", "severity": "low", "confidence": "high", "title": "Unknown device observed: aa:bb:cc:00:11:22", "description": "Observed a device not present in the trusted MAC baseline.", "affected_segment": "global", "occurrences": 1, "first_seen": now, "last_seen": now, "recommended_action": "Identify the device and add to trusted inventory if authorized.", "false_positive_note": "New legitimate devices can appear.", "source_ips": ["192.168.10.99"], "source_macs": ["aa:bb:cc:00:11:22"]},
            {"id": "finding-demo-4", "rule_id": "stp-topology-change", "severity": "medium", "confidence": "medium", "title": "STP topology/root change observed in vlan:10", "description": "Observed STP root/bridge change in vlan:10.", "affected_segment": "vlan:10", "occurrences": 2, "first_seen": now, "last_seen": now, "recommended_action": "Check switch logs and BPDU guard settings.", "false_positive_note": "Normal maintenance can cause topology changes.", "source_ips": [], "source_macs": ["00:11:22:33:44:55"]},
        ],
        "stats": {"total_bytes": 2457600, "malformed_packets": 0, "processed_packets": 15420, "bandwidth_bytes_per_sec": 20480.0},
    }


def _load_report_from_pcap(path: str) -> dict[str, Any]:
    from above.core.config import load_config
    from above.core.session import AnalysisSession

    cfg = load_config()
    session = AnalysisSession(cfg, db=None)
    return session.analyze_pcap(path, persist=False)


def _render_overview(report: dict[str, Any]) -> Table:
    table = Table(title="Overview", show_header=False, box=None)
    table.add_column("Key", style="cyan")
    table.add_column("Value", style="white")
    session = report.get("session", {})
    stats = report.get("stats", {})
    table.add_row("Version", str(report.get("above_version", __version__)))
    table.add_row("Session", str(session.get("name") or session.get("id") or ""))
    table.add_row("Source", str(session.get("source_path") or session.get("interface") or session.get("source_type") or ""))
    table.add_row("Status", str(session.get("status") or ""))
    table.add_row("Packets", str(report.get("packets", 0)))
    table.add_row("Bytes", str(stats.get("total_bytes", 0)))
    table.add_row("Devices", str(len(report.get("devices", []))))
    table.add_row("Findings", str(len(report.get("findings", []))))
    sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in report.get("findings", []):
        s = str(f.get("severity", "low")).lower()
        sev[s] = sev.get(s, 0) + 1
    table.add_row("Severity", f"critical={sev.get('critical',0)} high={sev.get('high',0)} medium={sev.get('medium',0)} low={sev.get('low',0)}")
    table.add_row("First seen", str(report.get("first_seen") or ""))
    table.add_row("Last seen", str(report.get("last_seen") or ""))
    return table


def _render_devices(report: dict[str, Any]) -> Table:
    table = Table(title="Devices")
    for col in ["MAC", "Vendor", "IPs", "Type", "Trusted", "Risk", "Packets"]:
        table.add_column(col)
    for d in report.get("devices", [])[:200]:
        table.add_row(
            str(d.get("mac", "")),
            str(d.get("vendor", "")),
            ", ".join((d.get("ips") or [])[:2]),
            str(d.get("device_type", "unknown")),
            "yes" if d.get("is_trusted") else "no",
            str(d.get("risk_score", 0)),
            str(d.get("packets", d.get("packet_count", 0))),
        )
    return table


def _render_findings(report: dict[str, Any]) -> Table:
    table = Table(title="Findings")
    for col in ["Severity", "Rule", "Title", "Segment", "Count"]:
        table.add_column(col)
    for f in report.get("findings", []):
        table.add_row(
            str(f.get("severity", "")),
            str(f.get("rule_id") or f.get("rule") or ""),
            str(f.get("title", ""))[:70],
            str(f.get("affected_segment") or ""),
            str(f.get("occurrences", 1)),
        )
    return table


def _render_protocols(report: dict[str, Any]) -> Table:
    table = Table(title="Protocol Distribution")
    table.add_column("Protocol")
    table.add_column("Packets", justify="right")
    for proto, count in sorted((report.get("protocols") or {}).items(), key=lambda x: (-int(x[1]), x[0])):
        table.add_row(str(proto), str(count))
    return table


# ---------------------------------------------------------------------------
# Textual app
# ---------------------------------------------------------------------------

def run_terminal_dashboard(config: Any = None, *, demo: bool = False, pcap_path: Optional[str] = None) -> None:
    """Run the Textual terminal dashboard."""
    try:
        from textual.app import App, ComposeResult
        from textual.binding import Binding
        from textual.containers import Container, Horizontal, Vertical, VerticalScroll
        from textual.widgets import (
            Header,
            Footer,
            Static,
            DataTable,
            TabbedContent,
            TabPane,
            Label,
            Markdown,
        )
    except Exception as exc:
        # Fallback to a simple Rich-rendered dashboard when Textual isn't usable.
        logger.warning("Textual unavailable, falling back to Rich dashboard: %s", exc)
        _run_rich_fallback(config=config, demo=demo, pcap_path=pcap_path)
        return

    # Load data
    if demo:
        report = _demo_report()
    elif pcap_path:
        report = _load_report_from_pcap(pcap_path)
    else:
        # Try to load latest session from DB, else demo.
        report = None
        if config is not None:
            try:
                from above.database.storage import Database
                db = Database(config.db_path)
                db.init()
                sessions = db.list_sessions(limit=1)
                if sessions:
                    s = sessions[0]
                    report = {
                        "schema_version": 2,
                        "above_version": __version__,
                        "session": s,
                        "packets": s.get("total_packets", 0),
                        "protocols": s.get("protocol_counts", {}),
                        "vlans": s.get("vlan_counts", {}),
                        "devices": db.list_devices(limit=500),
                        "findings": db.list_findings(session_id=s["id"], limit=500),
                        "stats": {},
                        "first_seen": s.get("started_at"),
                        "last_seen": s.get("ended_at"),
                    }
            except Exception:
                report = None
        if report is None:
            report = _demo_report()

    class AboveDashboardApp(App):
        CSS = """
        Screen { background: #0b1220; color: #e6eefc; }
        #title { dock: top; height: 3; content-align: center middle; background: #12203a; color: #7fe3c0; }
        DataTable { height: 1fr; }
        .panel { border: solid #2a3f5f; padding: 1; margin: 1; }
        .muted { color: #9fb0d0; }
        """

        BINDINGS = [
            Binding("q", "quit", "Quit"),
            Binding("f1", "tab('overview')", "Help/Overview"),
            Binding("f2", "tab('devices')", "Devices"),
            Binding("f3", "tab('findings')", "Findings"),
            Binding("f4", "tab('reports')", "Reports"),
            Binding("f5", "refresh", "Refresh"),
            Binding("f6", "tab('sessions')", "Sessions"),
            Binding("f7", "tab('ai')", "AI Assistant"),
            Binding("p", "pause", "Pause"),
            Binding("r", "resume", "Resume"),
        ]

        def __init__(self, report_data: dict[str, Any], **kwargs):
            super().__init__(**kwargs)
            self.report_data = report_data
            self.paused = False

        def compose(self) -> ComposeResult:
            yield Header(show_clock=True)
            yield Static(f"ABOVE 3.0 — See Beyond the Packets  |  v{__version__}", id="title")
            with TabbedContent(initial="overview"):
                with TabPane("Overview", id="overview"):
                    yield VerticalScroll(Static(self._overview_text(), id="overview_text"))
                with TabPane("Live Monitoring", id="live"):
                    yield VerticalScroll(Static(self._live_text(), id="live_text"))
                with TabPane("Devices", id="devices"):
                    yield DataTable(id="devices_table")
                with TabPane("Protocols", id="protocols"):
                    yield DataTable(id="protocols_table")
                with TabPane("Findings", id="findings"):
                    yield DataTable(id="findings_table")
                with TabPane("Topology", id="topology"):
                    yield VerticalScroll(Static(self._topology_text(), id="topology_text"))
                with TabPane("Sessions", id="sessions"):
                    yield Static(self._sessions_text(), id="sessions_text")
                with TabPane("AI Assistant", id="ai"):
                    yield VerticalScroll(Static(self._ai_text(), id="ai_text"))
                with TabPane("Reports", id="reports"):
                    yield VerticalScroll(Static(self._reports_text(), id="reports_text"))
                with TabPane("Config", id="config"):
                    yield VerticalScroll(Static(self._config_text(), id="config_text"))
                with TabPane("Help", id="help"):
                    yield VerticalScroll(Static(self._help_text(), id="help_text"))
            yield Footer()

        def on_mount(self) -> None:
            self._populate_tables()

        def _populate_tables(self) -> None:
            # Devices
            dt = self.query_one("#devices_table", DataTable)
            dt.clear(columns=True)
            dt.add_columns("MAC", "Vendor", "IP", "Type", "Trusted", "Risk", "Packets")
            for d in self.report_data.get("devices", []):
                dt.add_row(
                    str(d.get("mac", "")),
                    str(d.get("vendor", "")),
                    ", ".join((d.get("ips") or [])[:2]),
                    str(d.get("device_type", "unknown")),
                    "yes" if d.get("is_trusted") else "no",
                    str(d.get("risk_score", 0)),
                    str(d.get("packets", d.get("packet_count", 0))),
                )

            # Findings
            ft = self.query_one("#findings_table", DataTable)
            ft.clear(columns=True)
            ft.add_columns("Severity", "Rule", "Title", "Segment", "Count")
            for f in self.report_data.get("findings", []):
                ft.add_row(
                    str(f.get("severity", "")),
                    str(f.get("rule_id") or f.get("rule") or ""),
                    str(f.get("title", ""))[:80],
                    str(f.get("affected_segment") or ""),
                    str(f.get("occurrences", 1)),
                )

            # Protocols
            pt = self.query_one("#protocols_table", DataTable)
            pt.clear(columns=True)
            pt.add_columns("Protocol", "Packets")
            for proto, count in sorted((self.report_data.get("protocols") or {}).items(), key=lambda x: (-int(x[1]), x[0])):
                pt.add_row(str(proto), str(count))

            # VLANs
            vt = self.query_one("#vlans_table", DataTable)
            vt.clear(columns=True)
            vt.add_columns("VLAN", "Packets")
            for vlan, count in sorted((self.report_data.get("vlans") or {}).items(), key=lambda x: str(x[0])):
                vt.add_row(str(vlan), str(count))

        def _overview_text(self) -> str:
            r = self.report_data
            s = r.get("session", {})
            sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for f in r.get("findings", []):
                k = str(f.get("severity", "low")).lower()
                sev[k] = sev.get(k, 0) + 1
            lines = [
                "ABOVE 3.0 — See Beyond the Packets",
                "====================================",
                f"Version: {__version__}",
                f"Session: {s.get('name') or s.get('id') or ''}",
                f"Source: {s.get('source_path') or s.get('interface') or s.get('source_type') or ''}",
                f"Status: {s.get('status') or ''}",
                "",
                f"Packets: {r.get('packets', 0)}",
                f"Devices: {len(r.get('devices', []))}",
                f"Findings: {len(r.get('findings', []))}",
                f"  critical={sev.get('critical',0)} high={sev.get('high',0)} medium={sev.get('medium',0)} low={sev.get('low',0)}",
                "",
                f"VLANs observed: {len(r.get('vlans', {}))}",
                f"Protocols observed: {len(r.get('protocols', {}))}",
                "",
                "Keyboard: F1 Overview  F2 Devices  F3 Findings  F4 Reports  F5 Refresh  F6 Sessions  F7 AI  P Pause  R Resume  Q Quit",
            ]
            return "\n".join(lines)

        def _sessions_text(self) -> str:
            s = self.report_data.get("session", {})
            return (
                "Sessions\n========\n\n"
                f"Current session: {s.get('id','')}\n"
                f"Name: {s.get('name','')}\n"
                f"Type: {s.get('source_type','')}\n"
                f"Started: {s.get('started_at','')}\n"
                f"Ended: {s.get('ended_at','')}\n"
                f"Duration: {s.get('duration_seconds','')} s\n\n"
                "Use `above sessions list` for full history."
            )

        def _ai_text(self) -> str:
            return (
                "AI Security Assistant (Local Ollama)\n"
                "===================================\n\n"
                "Status: not connected in this view (use `above ai status`).\n\n"
                "Capabilities:\n"
                "- Summarize findings (above ai summarize --input report.json)\n"
                "- Explain findings (local deterministic fallback available)\n"
                "- Answer questions about reports (local fallback available)\n\n"
                "Safety:\n"
                "- Network-derived text is treated as untrusted data.\n"
                "- No automatic command execution.\n"
                "- No cloud upload by default."
            )

        def _reports_text(self) -> str:
            return (
                "Reports\n=======\n\n"
                "Generate reports with:\n"
                "  above analyze --input capture.pcap --report out.json\n"
                "  above report --input out.json --output report.html --format html\n"
                "  above report --input out.json --output report.pdf --format pdf\n"
                "  above report --input out.json --output report.md --format markdown\n"
                "  above report --input out.json --output events.jsonl --format jsonl\n"
            )

        def _live_text(self) -> str:
            r = self.report_data
            s = r.get("session", {})
            stats = r.get("stats", {})
            return (
                "Live Monitoring\n===============\n\n"
                f"Status: {'PAUSED' if self.paused else (s.get('status') or 'idle')}\n"
                f"Source: {s.get('source_path') or s.get('interface') or s.get('source_type') or ''}\n"
                f"Packets: {r.get('packets', 0)}\n"
                f"Bytes: {stats.get('total_bytes', 0)}\n"
                f"Bandwidth (B/s): {stats.get('bandwidth_bytes_per_sec', 0)}\n"
                f"Malformed: {stats.get('malformed_packets', 0)}\n\n"
                "Recent events are shown in the web dashboard live view.\n"
                "Use `above monitor --interface <iface>` for live capture.\n"
            )

        def _topology_text(self) -> str:
            r = self.report_data
            devices = r.get("devices", [])
            lines = ["Network Topology (observed)", "===========================", ""]
            lines.append(f"Observed devices: {len(devices)}")
            lines.append("")
            # Build simple textual topology summary from device/protocol observations.
            routers = [d for d in devices if d.get("device_type") in {"router", "network-infrastructure", "switch"}]
            endpoints = [d for d in devices if d not in routers]
            if routers:
                lines.append("Infrastructure nodes:")
                for d in routers[:50]:
                    lines.append(f"  - {d.get('mac')} {d.get('vendor','')} {','.join((d.get('ips') or [])[:1])} ({d.get('device_type')})")
            if endpoints:
                lines.append("")
                lines.append("Observed endpoints:")
                for d in endpoints[:50]:
                    lines.append(f"  - {d.get('mac')} {d.get('vendor','')} {','.join((d.get('ips') or [])[:1])} ({d.get('device_type')})")
            lines.append("")
            lines.append("Use `above topology show` or the web dashboard for relationship graph details.")
            return "\n".join(lines)

        def _config_text(self) -> str:
            return (
                "Configuration\n=============\n\n"
                "Use:\n"
                "  above config show\n"
                "  above config validate config/default.yaml\n"
                "  above config reset --output config/default.yaml\n\n"
                "Default config location: config/default.yaml\n"
                "Profiles: config/profiles/\n"
            )

        def _help_text(self) -> str:
            return (
                "ABOVE 3.0 Help\n==============\n\n"
                "Keyboard shortcuts:\n"
                "  F1  Overview/Help\n"
                "  F2  Devices\n"
                "  F3  Findings\n"
                "  F4  Reports\n"
                "  F5  Refresh\n"
                "  F6  Sessions\n"
                "  F7  AI Assistant\n"
                "  P   Pause monitoring (live mode)\n"
                "  R   Resume monitoring (live mode)\n"
                "  Q   Quit\n\n"
                "CLI examples:\n"
                "  above analyze --input capture.pcap --report report.json\n"
                "  above dashboard --demo\n"
                "  above dashboard --web\n"
            )

        def action_tab(self, tab_id: str) -> None:
            try:
                tabs = self.query_one(TabbedContent)
                tabs.active = tab_id
            except Exception:
                pass

        def action_refresh(self) -> None:
            self._populate_tables()
            try:
                self.query_one("#overview_text", Static).update(self._overview_text())
            except Exception:
                pass
            self.notify("Dashboard refreshed")

        def action_pause(self) -> None:
            self.paused = True
            self.notify("Monitoring paused (display state)")

        def action_resume(self) -> None:
            self.paused = False
            self.notify("Monitoring resumed (display state)")

    app = AboveDashboardApp(report)
    app.run()


def _run_rich_fallback(*, config: Any = None, demo: bool = False, pcap_path: Optional[str] = None) -> None:
    """Simple non-interactive Rich fallback."""
    from rich.console import Console

    console = Console()
    if demo:
        report = _demo_report()
    elif pcap_path:
        report = _load_report_from_pcap(pcap_path)
    else:
        report = _demo_report()

    console.print(Panel.fit("[bold cyan]ABOVE 3.0[/bold cyan] — Terminal Dashboard (Rich fallback)", border_style="cyan"))
    console.print(_render_overview(report))
    console.print(_render_protocols(report))
    console.print(_render_devices(report))
    console.print(_render_findings(report))
