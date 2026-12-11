"""ABOVE 3.0 CLI.

Supports both:
- New subcommand interface (``above analyze --input capture.pcap``)
- Legacy flag interface (``above --input capture.pcap --report report.json``)
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from above import __version__
from above.core.logger import setup_logging, get_logger

console = Console()
err_console = Console(stderr=True)
logger = get_logger("cli")

# ---------------------------------------------------------------------------
# Legacy banner (shown on interactive start only, not for machine-readable output)
# ---------------------------------------------------------------------------

BANNER = r"""
    _    ____   _____     _______   _____  ___
   / \  | __ ) / _ \ \   / / ____| |___ / / _ \
  / _ \ |  _ \| | | \ \ / /|  _|     |_ \| | | |
 / ___ \| |_) | |_| |\ V / | |___   ___) | |_| |
/_/   \_\____/ \___/  \_/  |_____| |____(_)___/
"""

PROJECT_LINKS = {
    "GitHub": "https://github.com/mrdineshpathro",
    "Instagram": "https://www.instagram.com/mr_dineshpatro",
    "Support": "https://buymeacoffee.com/mrdineshpathro",
}


def show_banner(*, interactive: bool = True) -> None:
    if not interactive:
        return
    console.print(Text(BANNER, style="bold cyan"))
    console.print("[bold white]ABOVE 3.0[/bold white] — [cyan]See Beyond the Packets[/cyan]")
    console.print(f"[dim]Version:[/dim] {__version__}")
    console.print("[dim]Author:[/dim] Dinesh Pathro (mrdineshpathro)")
    console.print("[dim]Original author:[/dim] Mahama Bazarov (Caster)")
    console.print(f"[dim]Repository:[/dim] https://github.com/mrdineshpathro/Above2.0")
    console.print()
    console.print("[bold]Project links[/bold]")
    for name, url in PROJECT_LINKS.items():
        console.print(f"  [cyan]{name}:[/cyan] {url}")
    console.print()
    console.print("[yellow]Authorized use only.[/yellow] Passive monitoring for networks you own or are explicitly authorized to assess.")
    console.print()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"ABOVE {__version__}")
        raise typer.Exit()


def _load_config_or_exit(config_path: Optional[str] = None, profile: Optional[str] = None):
    from above.core.config import load_config, ConfigurationError

    try:
        return load_config(config_path, profile=profile)
    except ConfigurationError as exc:
        err_console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(code=2) from exc


def _print_json(data: object) -> None:
    # Machine-readable output: no banner, no color noise.
    sys.stdout.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def _ensure_db(config):
    from above.database.storage import Database

    db = Database(config.db_path)
    db.init()
    return db


# ---------------------------------------------------------------------------
# Typer app
# ---------------------------------------------------------------------------

app = typer.Typer(
    name="above",
    help="ABOVE 3.0 — Advanced Network Security Monitoring & Intelligence Framework. See Beyond the Packets.",
    add_completion=False,
    no_args_is_help=False,
    invoke_without_command=True,
    rich_markup_mode="rich",
)


@app.callback()
def root(
    ctx: typer.Context,
    version: bool = typer.Option(False, "--version", help="Show version and exit.", callback=_version_callback, is_eager=True),
    # Legacy flags (backward compat)
    interface: Optional[str] = typer.Option(None, "--interface", help="Interface for traffic listening (legacy)."),
    timer: Optional[int] = typer.Option(None, "--timer", help="Time in seconds to capture packets (legacy)."),
    output: Optional[str] = typer.Option(None, "--output", help="Write captured packets to PCAP (legacy)."),
    input_file: Optional[str] = typer.Option(None, "--input", help="PCAP/PCAPNG file to analyze (legacy)."),
    passive_arp: bool = typer.Option(False, "--passive-arp", help="Passive ARP host discovery (legacy)."),
    search_vlan: bool = typer.Option(False, "--search-vlan", help="VLAN search (legacy)."),
    report: Optional[str] = typer.Option(None, "--report", help="Write passive analysis report (legacy)."),
    format: str = typer.Option("json", "--format", help="Report format: json or csv (legacy)."),
    protocol: Optional[list[str]] = typer.Option(None, "--protocol", help="Only include this protocol (repeatable, legacy)."),
    address: Optional[str] = typer.Option(None, "--address", help="Only include this IP or MAC (legacy)."),
    vlan: Optional[int] = typer.Option(None, "--vlan", help="Only include this VLAN ID (legacy)."),
    severity: Optional[str] = typer.Option(None, "--severity", help="Only include findings of this severity (legacy)."),
    allowlist: Optional[list[str]] = typer.Option(None, "--allowlist", help="Suppress alerts for this IP or MAC (repeatable, legacy)."),
) -> None:
    """ABOVE 3.0 root command / legacy compatibility handler."""
    ctx.obj = ctx.obj or {}

    # If a subcommand is being invoked, don't run legacy behavior.
    if ctx.invoked_subcommand is not None:
        return

    # Detect legacy usage.
    legacy_flags_used = any([
        interface, timer, output, input_file, passive_arp, search_vlan,
        report, protocol, address, vlan is not None, severity, allowlist,
    ])

    if not legacy_flags_used:
        # No subcommand and no legacy flags: show banner + help.
        show_banner(interactive=True)
        console.print(ctx.get_help())
        raise typer.Exit()

    # Legacy mode.
    _run_legacy_mode(
        interface=interface,
        timer=timer,
        output=output,
        input_file=input_file,
        passive_arp=passive_arp,
        search_vlan=search_vlan,
        report=report,
        format=format,
        protocol=protocol,
        address=address,
        vlan=vlan,
        severity=severity,
        allowlist=allowlist or [],
    )


def _run_legacy_mode(
    *,
    interface: Optional[str],
    timer: Optional[int],
    output: Optional[str],
    input_file: Optional[str],
    passive_arp: bool,
    search_vlan: bool,
    report: Optional[str],
    format: str,
    protocol: Optional[list[str]],
    address: Optional[str],
    vlan: Optional[int],
    severity: Optional[str],
    allowlist: list[str],
) -> None:
    """Handle the v2-style flag interface."""
    # Report mode (passive analysis) - preserves v2 behavior.
    if report:
        from above.analysis import Analyzer, write_report

        if bool(input_file) == bool(interface):
            err_console.print("[red]--report requires exactly one of --input or --interface[/red]")
            raise typer.Exit(code=2)
        if passive_arp or search_vlan or output:
            err_console.print("[red]--report cannot be combined with --passive-arp, --search-vlan, or --output[/red]")
            raise typer.Exit(code=2)
        if format not in {"json", "csv"}:
            err_console.print("[red]Legacy --report supports --format json or csv[/red]")
            raise typer.Exit(code=2)

        analyzer = Analyzer(protocol, address, vlan, severity, allowlist)
        try:
            if input_file:
                from above.core.capture import iter_pcap_packets

                for packet in iter_pcap_packets(input_file):
                    analyzer.observe(packet)
            else:
                from above.core.capture import sniff_live

                sniff_live(
                    interface,  # type: ignore[arg-type]
                    prn=analyzer.observe,
                    timeout=timer,
                )
            result = analyzer.report()
            write_report(result, report, format)
            # Machine-friendly summary on stdout (v2 style).
            print(
                f"Analyzed {result['packets']} packets; {len(result['devices'])} devices and {len(result['findings'])} observations. Report: {report}"
            )
        except (OSError, ValueError, RuntimeError) as exc:
            err_console.print(f"Analysis failed: {exc}")
            raise typer.Exit(code=1) from exc
        except Exception as exc:
            err_console.print(f"Analysis failed: {exc}")
            raise typer.Exit(code=1) from exc
        return

    # Legacy console modes (sanitized).
    from above.legacy.console import run_legacy_console_mode

    try:
        rc = run_legacy_console_mode(
            interface=interface,
            timer=timer,
            output=output,
            input_file=input_file,
            passive_arp=passive_arp,
            search_vlan=search_vlan,
        )
    except KeyboardInterrupt:
        err_console.print("\n[!] Interrupted.")
        raise typer.Exit(code=130)
    if rc:
        raise typer.Exit(code=rc)


def main(argv: list[str] | None = None) -> int:
    """Console script entrypoint."""
    import click

    try:
        app(args=argv, prog_name="above", standalone_mode=False)
        return 0
    except click.exceptions.Exit as exc:
        return int(exc.exit_code)
    except click.exceptions.Abort:
        err_console.print("[red]Aborted.[/red]")
        return 1
    except click.ClickException as exc:
        exc.show()
        return int(exc.exit_code)
    except KeyboardInterrupt:
        err_console.print("\n[red]Interrupted.[/red]")
        return 130
    except SystemExit as exc:
        if isinstance(exc.code, int):
            return exc.code
        return 1 if exc.code else 0


if __name__ == "__main__":
    raise SystemExit(main())


# ---------------------------------------------------------------------------
# doctor
# ---------------------------------------------------------------------------


@app.command()
def doctor(
    config: Optional[str] = typer.Option(None, "--config", help="Path to config YAML."),
) -> None:
    """Check environment, dependencies, and capture readiness."""
    from above.core.doctor import run_doctor

    cfg = _load_config_or_exit(config)
    report = run_doctor(cfg)
    ok = report.get("ok", False)

    table = Table(title="ABOVE 3.0 Doctor")
    table.add_column("Check")
    table.add_column("Status")
    table.add_column("Details")
    for check in report.get("checks", []):
        status = check.get("status", "unknown")
        style = "green" if status == "ok" else "yellow" if status == "warn" else "red"
        table.add_row(check.get("name", ""), f"[{style}]{status}[/{style}]", str(check.get("details", "")))
    console.print(table)
    if not ok:
        raise typer.Exit(code=1)


# ---------------------------------------------------------------------------
# interfaces
# ---------------------------------------------------------------------------


@app.command("interfaces")
def interfaces_cmd() -> None:
    """List available network interfaces."""
    from above.core.interfaces import list_interfaces

    items = list_interfaces()
    if not items:
        console.print("[yellow]No interfaces detected.[/yellow]")
        return
    table = Table(title="Network Interfaces")
    table.add_column("Name")
    table.add_column("Up")
    table.add_column("Loopback")
    table.add_column("MAC")
    table.add_column("IPv4")
    table.add_column("IPv6")
    for it in items:
        table.add_row(
            it.name,
            "yes" if it.is_up else "no",
            "yes" if it.is_loopback else "no",
            it.mac or "",
            ", ".join(it.ipv4),
            ", ".join(it.ipv6[:2]),
        )
    console.print(table)


# ---------------------------------------------------------------------------
# analyze
# ---------------------------------------------------------------------------


@app.command()
def analyze(
    input: str = typer.Option(..., "--input", help="PCAP/PCAPNG file to analyze."),
    report: Optional[str] = typer.Option(None, "--report", help="Output report path."),
    format: str = typer.Option("json", "--format", help="Report format: json,csv,html,pdf,markdown,jsonl,syslog."),
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
    profile: Optional[str] = typer.Option(None, "--profile", help="Config profile name."),
    anonymize: bool = typer.Option(False, "--anonymize", help="Anonymize IP/MAC/hostnames in report."),
    no_db: bool = typer.Option(False, "--no-db", help="Do not persist results to the database."),
) -> None:
    """Analyze a PCAP/PCAPNG file offline (no root required)."""
    from above.core.session import AnalysisSession

    cfg = _load_config_or_exit(config, profile)
    db = None
    if not no_db:
        try:
            db = _ensure_db(cfg)
        except Exception as exc:
            logger.warning("Database unavailable, continuing without persistence: %s", exc)
    session = AnalysisSession(cfg, db=db)
    try:
        result = session.analyze_pcap(input, persist=(db is not None))
    except Exception as exc:
        err_console.print(f"[red]Analysis failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    # Output report
    if report:
        from above.reporting.manager import generate_report

        out = generate_report(result, report, format, anonymize=anonymize)
        console.print(f"[green]Report written:[/green] {out}")
    else:
        # Default: write JSON to stdout only when explicitly desired? No - be safe.
        # Print summary to console.
        pass

    console.print(
        f"Analyzed {result['packets']} packets; {len(result['devices'])} devices; {len(result['findings'])} findings."
    )
    if not report:
        # Suggest next step.
        console.print("[dim]Tip: use --report out.json (or .html/.pdf/.csv/.md/.jsonl) to export.[/dim]")


# ---------------------------------------------------------------------------
# monitor
# ---------------------------------------------------------------------------


@app.command()
def monitor(
    interface: Optional[str] = typer.Option(None, "--interface", help="Network interface to monitor."),
    duration: Optional[int] = typer.Option(None, "--duration", "--timer", help="Duration in seconds."),
    report: Optional[str] = typer.Option(None, "--report", help="Output report path."),
    format: str = typer.Option("json", "--format", help="Report format."),
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
    profile: Optional[str] = typer.Option(None, "--profile", help="Config profile name."),
    no_db: bool = typer.Option(False, "--no-db", help="Do not persist results to database."),
) -> None:
    """Live passive monitoring on an interface (requires capture privileges)."""
    from above.core.session import AnalysisSession

    cfg = _load_config_or_exit(config, profile)
    iface = interface or cfg.capture.interface
    if not iface:
        err_console.print("[red]No interface specified.[/red] Use --interface or set capture.interface in config.")
        raise typer.Exit(code=2)

    db = None
    if not no_db:
        try:
            db = _ensure_db(cfg)
        except Exception as exc:
            logger.warning("Database unavailable, continuing without persistence: %s", exc)

    session = AnalysisSession(cfg, db=db)
    console.print(f"[cyan]Starting passive monitoring on {iface}...[/cyan] (Ctrl+C to stop)")
    try:
        result = session.monitor_live(iface, duration=duration, persist=(db is not None))
    except KeyboardInterrupt:
        session.controller.stop()
        result = session.build_report()
    except Exception as exc:
        err_console.print(f"[red]Monitoring failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    if report:
        from above.reporting.manager import generate_report

        out = generate_report(result, report, format)
        console.print(f"[green]Report written:[/green] {out}")

    console.print(
        f"Captured {result['packets']} packets; {len(result['devices'])} devices; {len(result['findings'])} findings."
    )


# ---------------------------------------------------------------------------
# logs
# ---------------------------------------------------------------------------


@app.command()
def logs(
    lines: int = typer.Option(100, "--lines", "-n", help="Number of log lines to show."),
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
) -> None:
    """Show recent ABOVE log lines."""
    cfg = _load_config_or_exit(config)
    log_file = cfg.logging.file
    if not log_file:
        # Default location
        candidate = cfg.resolve_path("above.log")
        log_file = str(candidate)
    path = Path(log_file)
    if not path.exists():
        console.print(f"[yellow]No log file found at {path}[/yellow]")
        return
    content = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for line in content[-lines:]:
        console.print(line)


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------


@app.command("report")
def report_cmd(
    input: Optional[str] = typer.Option(None, "--input", help="Input JSON report to convert/export."),
    output: str = typer.Option("above-report.json", "--output", "-o", help="Output report path."),
    format: str = typer.Option("json", "--format", help="Output format: json,csv,html,pdf,markdown,jsonl,syslog."),
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
    anonymize: bool = typer.Option(False, "--anonymize", help="Anonymize IPs/MACs/hostnames."),
) -> None:
    """Generate or convert a report."""
    from above.reporting.manager import generate_report

    cfg = _load_config_or_exit(config)
    if input:
        src = Path(input)
        if not src.exists():
            err_console.print(f"[red]Input not found:[/red] {src}")
            raise typer.Exit(code=2)
        try:
            payload = json.loads(src.read_text(encoding="utf-8"))
        except Exception as exc:
            err_console.print(f"[red]Failed to read input JSON:[/red] {exc}")
            raise typer.Exit(code=2) from exc
    else:
        # Generate from latest DB session.
        db = _ensure_db(cfg)
        sessions = db.list_sessions(limit=1)
        if not sessions:
            err_console.print("[red]No input provided and no sessions found in database.[/red]")
            raise typer.Exit(code=2)
        session = sessions[0]
        findings = db.list_findings(session_id=session["id"], limit=10000)
        devices = db.list_devices(limit=10000)
        from datetime import datetime as _dt, timezone as _tz
        payload = {
            "schema_version": 2,
            "above_version": __version__,
            "generated_at": _dt.now(_tz.utc).isoformat(),
            "session": session,
            "packets": session.get("total_packets", 0),
            "first_seen": session.get("started_at"),
            "last_seen": session.get("ended_at"),
            "protocols": session.get("protocol_counts", {}),
            "vlans": session.get("vlan_counts", {}),
            "devices": devices,
            "findings": findings,
        }

    out = generate_report(payload, output, format, anonymize=anonymize)
    console.print(f"[green]Report written:[/green] {out}")


# ---------------------------------------------------------------------------
# dashboard
# ---------------------------------------------------------------------------


@app.command("dashboard")
def dashboard_cmd(
    web: bool = typer.Option(False, "--web", help="Run the local web dashboard."),
    demo: bool = typer.Option(False, "--demo", help="Run in demo mode with synthetic data."),
    host: Optional[str] = typer.Option(None, "--host", help="Web dashboard host (default: 127.0.0.1)."),
    port: Optional[int] = typer.Option(None, "--port", help="Web dashboard port (default: 8080)."),
    input: Optional[str] = typer.Option(None, "--input", help="PCAP file to preload into dashboard."),
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
) -> None:
    """Run the terminal dashboard (default) or web dashboard (--web)."""
    cfg = _load_config_or_exit(config)

    if web:
        from above.dashboard.web import run_web_dashboard

        run_host = host or cfg.dashboard.host
        run_port = port or cfg.dashboard.port
        # Safety: do not expose by default.
        if run_host not in {"127.0.0.1", "localhost", "::1"} and not cfg.dashboard.allow_remote:
            err_console.print(
                "[red]Refusing to bind web dashboard to a non-localhost address without allow_remote=true in config.[/red]"
            )
            raise typer.Exit(code=2)
        console.print(f"[cyan]Starting ABOVE web dashboard on http://{run_host}:{run_port}[/cyan]")
        run_web_dashboard(cfg, host=run_host, port=run_port, demo=demo, pcap_path=input)
        return

    # Terminal dashboard
    from above.dashboard.terminal import run_terminal_dashboard

    run_terminal_dashboard(cfg, demo=demo, pcap_path=input)


# ---------------------------------------------------------------------------
# devices group
# ---------------------------------------------------------------------------

devices_app = typer.Typer(help="Device inventory commands.")
app.add_typer(devices_app, name="devices")


@devices_app.command("list")
def devices_list(
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
    limit: int = typer.Option(100, "--limit", help="Max devices."),
    json_output: bool = typer.Option(False, "--json", help="JSON output."),
) -> None:
    """List observed devices from the database."""
    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    rows = db.list_devices(limit=limit)
    if json_output:
        _print_json(rows)
        return
    table = Table(title="Device Inventory")
    table.add_column("MAC")
    table.add_column("Vendor")
    table.add_column("IPs")
    table.add_column("Type")
    table.add_column("Trusted")
    table.add_column("Risk")
    table.add_column("Packets")
    table.add_column("Last seen")
    for d in rows:
        table.add_row(
            d.get("mac", ""),
            d.get("vendor", ""),
            ", ".join((d.get("ips") or [])[:2]),
            d.get("device_type", "unknown"),
            "yes" if d.get("is_trusted") else "no",
            str(d.get("risk_score", 0)),
            str(d.get("packet_count", 0)),
            str(d.get("last_seen", "")),
        )
    console.print(table)


@devices_app.command("history")
def devices_history(
    mac: str = typer.Option(..., "--mac", help="Device MAC address."),
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
    limit: int = typer.Option(100, "--limit", help="Max history rows."),
) -> None:
    """Show history for a device."""
    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    rows = db.list_device_history(mac, limit=limit)
    if not rows:
        console.print(f"[yellow]No history found for {mac}[/yellow]")
        return
    table = Table(title=f"Device History: {mac}")
    table.add_column("Session")
    table.add_column("Observed at")
    table.add_column("IPs")
    table.add_column("Protocols")
    table.add_column("Packets")
    for r in rows:
        table.add_row(
            str(r.get("session_id") or ""),
            str(r.get("observed_at") or ""),
            ", ".join(r.get("ip_addresses") or []),
            ", ".join(r.get("protocols") or []),
            str(r.get("packet_count", 0)),
        )
    console.print(table)


# ---------------------------------------------------------------------------
# findings group
# ---------------------------------------------------------------------------

findings_app = typer.Typer(help="Security finding commands.")
app.add_typer(findings_app, name="findings")


@findings_app.command("list")
def findings_list(
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
    severity: Optional[str] = typer.Option(None, "--severity", help="Filter by severity."),
    session_id: Optional[str] = typer.Option(None, "--session", help="Filter by session ID."),
    limit: int = typer.Option(100, "--limit", help="Max rows."),
    json_output: bool = typer.Option(False, "--json", help="JSON output."),
) -> None:
    """List findings."""
    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    rows = db.list_findings(severity=severity, session_id=session_id, limit=limit)
    if json_output:
        _print_json(rows)
        return
    table = Table(title="Security Findings")
    table.add_column("Severity")
    table.add_column("Rule")
    table.add_column("Title")
    table.add_column("Segment")
    table.add_column("Count")
    table.add_column("Last seen")
    for f in rows:
        table.add_row(
            f.get("severity", ""),
            f.get("rule_id", ""),
            f.get("title", ""),
            str(f.get("affected_segment") or ""),
            str(f.get("occurrences", 1)),
            str(f.get("last_seen", "")),
        )
    console.print(table)


@findings_app.command("summary")
def findings_summary(
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
    session_id: Optional[str] = typer.Option(None, "--session", help="Session ID."),
) -> None:
    """Show finding summary."""
    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    summary = db.finding_summary(session_id=session_id)
    console.print_json(json.dumps(summary, ensure_ascii=False))


@findings_app.command("acknowledge")
def findings_ack(
    finding_id: str = typer.Argument(..., help="Finding ID to acknowledge."),
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
    actor: str = typer.Option("user", "--actor", help="Actor name."),
) -> None:
    """Acknowledge a finding."""
    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    ok = db.acknowledge_finding(finding_id, actor=actor)
    if not ok:
        err_console.print(f"[red]Finding not found:[/red] {finding_id}")
        raise typer.Exit(code=1)
    db.add_audit_log(action="acknowledge_finding", actor=actor, resource_type="finding", resource_id=finding_id)
    console.print(f"[green]Acknowledged finding {finding_id}[/green]")


# ---------------------------------------------------------------------------
# sessions group
# ---------------------------------------------------------------------------

sessions_app = typer.Typer(help="Monitoring session commands.")
app.add_typer(sessions_app, name="sessions")


@sessions_app.command("list")
def sessions_list(
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
    limit: int = typer.Option(50, "--limit", help="Max rows."),
    json_output: bool = typer.Option(False, "--json", help="JSON output."),
) -> None:
    """List monitoring sessions."""
    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    rows = db.list_sessions(limit=limit)
    if json_output:
        _print_json(rows)
        return
    table = Table(title="Sessions")
    table.add_column("ID")
    table.add_column("Name")
    table.add_column("Type")
    table.add_column("Packets")
    table.add_column("Devices")
    table.add_column("Findings")
    table.add_column("Started")
    table.add_column("Status")
    for s in rows:
        table.add_row(
            s.get("id", ""),
            str(s.get("name") or ""),
            s.get("source_type", ""),
            str(s.get("total_packets", 0)),
            str(s.get("total_devices", 0)),
            str(s.get("total_findings", 0)),
            str(s.get("started_at") or ""),
            s.get("status", ""),
        )
    console.print(table)


@sessions_app.command("compare")
def sessions_compare(
    session_a: str = typer.Argument(..., help="First session ID."),
    session_b: str = typer.Argument(..., help="Second session ID."),
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
) -> None:
    """Compare two sessions."""
    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    a = db.get_session(session_a)
    b = db.get_session(session_b)
    if not a or not b:
        err_console.print("[red]One or both sessions not found.[/red]")
        raise typer.Exit(code=1)

    table = Table(title="Session Comparison")
    table.add_column("Metric")
    table.add_column(session_a)
    table.add_column(session_b)
    table.add_column("Delta (B-A)")

    def _num(key: str) -> tuple[int, int]:
        va = int(a.get(key) or 0)
        vb = int(b.get(key) or 0)
        return va, vb

    for key in ["total_packets", "total_devices", "total_findings", "duration_seconds"]:
        va, vb = _num(key)
        table.add_row(key, str(va), str(vb), str(vb - va))

    # Protocol deltas
    pa = a.get("protocol_counts") or {}
    pb = b.get("protocol_counts") or {}
    all_protos = sorted(set(pa) | set(pb))
    console.print(table)

    if all_protos:
        ptable = Table(title="Protocol Comparison")
        ptable.add_column("Protocol")
        ptable.add_column("A")
        ptable.add_column("B")
        ptable.add_column("Delta")
        for proto in all_protos:
            va = int(pa.get(proto, 0))
            vb = int(pb.get(proto, 0))
            ptable.add_row(proto, str(va), str(vb), str(vb - va))
        console.print(ptable)


# ---------------------------------------------------------------------------
# topology group
# ---------------------------------------------------------------------------

topology_app = typer.Typer(help="Topology commands.")
app.add_typer(topology_app, name="topology")


@topology_app.command("show")
def topology_show(
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
    session_id: Optional[str] = typer.Option(None, "--session", help="Session ID."),
    limit: int = typer.Option(200, "--limit", help="Max relationships."),
) -> None:
    """Show observed topology relationships."""
    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    rows = db.list_topology_relationships(session_id=session_id, limit=limit)
    if not rows:
        console.print("[yellow]No topology relationships recorded yet.[/yellow]")
        console.print("[dim]Topology relationships are built from observed L2/L3 metadata during analysis sessions.[/dim]")
        return
    table = Table(title="Topology Relationships")
    table.add_column("Source")
    table.add_column("Target")
    table.add_column("Type")
    table.add_column("Protocol")
    table.add_column("Confidence")
    for r in rows:
        table.add_row(r["source"], r["target"], r["type"], r.get("protocol", ""), r.get("confidence", ""))
    console.print(table)


@topology_app.command("export")
def topology_export(
    output: str = typer.Option("topology.json", "--output", "-o", help="Output file."),
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
    session_id: Optional[str] = typer.Option(None, "--session", help="Session ID."),
) -> None:
    """Export topology relationships to JSON."""
    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    rows = db.list_topology_relationships(session_id=session_id, limit=10000)
    Path(output).write_text(json.dumps({"relationships": rows}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    console.print(f"[green]Topology exported:[/green] {output}")


# ---------------------------------------------------------------------------
# rules group
# ---------------------------------------------------------------------------

rules_app = typer.Typer(help="Detection rule commands.")
app.add_typer(rules_app, name="rules")


@rules_app.command("list")
def rules_list(
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
) -> None:
    """List detection rules (built-in + configured)."""
    from above.detection.rules import get_default_rule_definitions, load_rules_from_dir, merge_rules

    cfg = _load_config_or_exit(config)
    defaults = get_default_rule_definitions()
    rules_dir = Path(cfg.rules_dir)
    if not rules_dir.is_absolute():
        # try cwd then project root
        cwd_candidate = Path.cwd() / rules_dir
        rules_dir = cwd_candidate if cwd_candidate.exists() else (Path(__file__).resolve().parents[1] / rules_dir)
    overrides = load_rules_from_dir(rules_dir) if rules_dir.exists() else []
    merged = merge_rules(defaults, overrides)

    table = Table(title="Detection Rules")
    table.add_column("ID")
    table.add_column("Name")
    table.add_column("Severity")
    table.add_column("Protocol")
    table.add_column("Enabled")
    for r in merged:
        table.add_row(r.id, r.name, r.severity, r.protocol, "yes" if r.enabled else "no")
    console.print(table)


@rules_app.command("validate")
def rules_validate(
    path: str = typer.Argument(..., help="Rule file or directory."),
) -> None:
    """Validate rule YAML file(s)."""
    from above.detection.rules import load_rules_file, load_rules_from_dir

    p = Path(path)
    try:
        if p.is_dir():
            rules = load_rules_from_dir(p)
        else:
            rules = load_rules_file(p)
    except Exception as exc:
        err_console.print(f"[red]Validation failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    console.print(f"[green]Valid.[/green] Loaded {len(rules)} rule(s).")


@rules_app.command("enable")
def rules_enable(
    rule_id: str = typer.Argument(..., help="Rule ID."),
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
) -> None:
    """Enable a rule in the local DB settings."""
    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    disabled = set(db.get_setting("disabled_rules", []) or [])
    disabled.discard(rule_id)
    db.set_setting("disabled_rules", sorted(disabled))
    console.print(f"[green]Enabled rule {rule_id}[/green]")


@rules_app.command("disable")
def rules_disable(
    rule_id: str = typer.Argument(..., help="Rule ID."),
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
) -> None:
    """Disable a rule in the local DB settings."""
    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    disabled = set(db.get_setting("disabled_rules", []) or [])
    disabled.add(rule_id)
    db.set_setting("disabled_rules", sorted(disabled))
    console.print(f"[green]Disabled rule {rule_id}[/green]")


# ---------------------------------------------------------------------------
# config group
# ---------------------------------------------------------------------------

config_app = typer.Typer(help="Configuration commands.")
app.add_typer(config_app, name="config")


@config_app.command("show")
def config_show(
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
    profile: Optional[str] = typer.Option(None, "--profile", help="Profile name."),
) -> None:
    """Show effective configuration (secrets redacted)."""
    cfg = _load_config_or_exit(config, profile)
    data = cfg.model_dump(mode="json")
    # Redact sensitive fields.
    for k in ["bot_token", "webhook_url", "password", "secret_key", "password_hash"]:
        _redact_key(data, k)
    console.print_json(json.dumps(data, ensure_ascii=False))


def _redact_key(obj: object, key: str) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == key and v:
                obj[k] = "***REDACTED***"
            else:
                _redact_key(v, key)
    elif isinstance(obj, list):
        for item in obj:
            _redact_key(item, key)


@config_app.command("validate")
def config_validate(
    path: str = typer.Argument(..., help="Config file to validate."),
) -> None:
    """Validate a config YAML file."""
    from above.core.config import validate_config_file

    try:
        cfg = validate_config_file(path)
    except Exception as exc:
        err_console.print(f"[red]Invalid config:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    console.print(f"[green]Config valid.[/green] Profile={cfg.profile} version={cfg.version}")


@config_app.command("reset")
def config_reset(
    output: str = typer.Option("config/default.yaml", "--output", "-o", help="Where to write default config."),
) -> None:
    """Write a default config file."""
    from above.core.config import save_default_config

    path = save_default_config(output)
    console.print(f"[green]Default config written:[/green] {path}")


# ---------------------------------------------------------------------------
# database group
# ---------------------------------------------------------------------------

database_app = typer.Typer(help="Database commands.")
app.add_typer(database_app, name="database")


@database_app.command("status")
def database_status(
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
) -> None:
    """Show database status."""
    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    console.print_json(json.dumps(db.status(), ensure_ascii=False))


@database_app.command("backup")
def database_backup(
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
    output_dir: Optional[str] = typer.Option(None, "--output-dir", help="Backup directory."),
) -> None:
    """Backup the database."""
    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    dest = db.backup(output_dir or cfg.backups_path)
    console.print(f"[green]Backup created:[/green] {dest}")


@database_app.command("restore")
def database_restore(
    backup_file: str = typer.Argument(..., help="Backup DB file to restore."),
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
    yes: bool = typer.Option(False, "--yes", help="Confirm restore."),
) -> None:
    """Restore the database from a backup."""
    if not yes:
        err_console.print("[yellow]Restore will overwrite the current database. Re-run with --yes to confirm.[/yellow]")
        raise typer.Exit(code=2)
    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    db.restore(backup_file)
    console.print(f"[green]Database restored from:[/green] {backup_file}")


# ---------------------------------------------------------------------------
# privacy group
# ---------------------------------------------------------------------------

privacy_app = typer.Typer(help="Privacy and retention commands.")
app.add_typer(privacy_app, name="privacy")


@privacy_app.command("status")
def privacy_status(
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
) -> None:
    """Show privacy/retention settings and DB stats."""
    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    status = {
        "privacy": cfg.privacy.model_dump(mode="json"),
        "retention_days": cfg.database.retention_days,
        "database": db.status(),
    }
    console.print_json(json.dumps(status, ensure_ascii=False))


@privacy_app.command("cleanup")
def privacy_cleanup(
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
    retention_days: Optional[int] = typer.Option(None, "--retention-days", help="Override retention days."),
    yes: bool = typer.Option(False, "--yes", help="Confirm cleanup."),
) -> None:
    """Delete old data according to retention policy."""
    if not yes:
        err_console.print("[yellow]This will delete old sessions/findings/logs. Re-run with --yes to confirm.[/yellow]")
        raise typer.Exit(code=2)
    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    days = retention_days if retention_days is not None else cfg.database.retention_days
    result = db.cleanup(retention_days=days, max_findings=cfg.database.max_findings, max_events=cfg.database.max_events, vacuum=cfg.database.vacuum_on_cleanup)
    db.add_audit_log(action="privacy_cleanup", resource_type="database", details={"retention_days": days, "deleted": result})
    console.print_json(json.dumps({"deleted": result, "retention_days": days}, ensure_ascii=False))


# ---------------------------------------------------------------------------
# plugins group
# ---------------------------------------------------------------------------

plugins_app = typer.Typer(help="Plugin commands.")
app.add_typer(plugins_app, name="plugins")


@plugins_app.command("list")
def plugins_list(
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
) -> None:
    """List discovered plugins."""
    from above.plugins.manager import PluginManager

    cfg = _load_config_or_exit(config)
    mgr = PluginManager(cfg)
    plugins = mgr.discover()
    if not plugins:
        console.print("[yellow]No plugins discovered.[/yellow]")
        return
    table = Table(title="Plugins")
    table.add_column("Name")
    table.add_column("Version")
    table.add_column("Type")
    table.add_column("Enabled")
    table.add_column("Description")
    for p in plugins:
        table.add_row(p.get("name",""), p.get("version",""), p.get("type",""), "yes" if p.get("enabled") else "no", p.get("description",""))
    console.print(table)


@plugins_app.command("info")
def plugins_info(
    name: str = typer.Argument(..., help="Plugin name."),
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
) -> None:
    """Show plugin details."""
    from above.plugins.manager import PluginManager

    cfg = _load_config_or_exit(config)
    mgr = PluginManager(cfg)
    info = mgr.get_plugin_info(name)
    if not info:
        err_console.print(f"[red]Plugin not found:[/red] {name}")
        raise typer.Exit(code=1)
    console.print_json(json.dumps(info, ensure_ascii=False))


# ---------------------------------------------------------------------------
# alerts group
# ---------------------------------------------------------------------------

alerts_app = typer.Typer(help="Alert/notification commands.")
app.add_typer(alerts_app, name="alerts")


@alerts_app.command("status")
def alerts_status(
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
) -> None:
    """Show alerting configuration and recent history."""
    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    history = db.list_notifications(limit=20)
    status = {
        "enabled": cfg.alerts.enabled,
        "channels": {
            "telegram": cfg.alerts.telegram.enabled,
            "discord": cfg.alerts.discord.enabled,
            "email": cfg.alerts.email.enabled,
        },
        "recent_notifications": history,
    }
    console.print_json(json.dumps(status, ensure_ascii=False))


@alerts_app.command("test")
def alerts_test(
    channel: str = typer.Option("all", "--channel", help="Channel to test: telegram, discord, email, all."),
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
) -> None:
    """Send a test notification (only to explicitly configured channels)."""
    from above.alerts.manager import AlertManager

    cfg = _load_config_or_exit(config)
    db = _ensure_db(cfg)
    mgr = AlertManager(cfg, db=db)
    result = mgr.send_test(channel=channel)
    console.print_json(json.dumps(result, ensure_ascii=False))


# ---------------------------------------------------------------------------
# ai group
# ---------------------------------------------------------------------------

ai_app = typer.Typer(help="AI assistant commands (local Ollama).")
app.add_typer(ai_app, name="ai")


@ai_app.command("status")
def ai_status(
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
) -> None:
    """Show AI/Ollama status."""
    from above.intelligence.ollama_client import OllamaClient

    cfg = _load_config_or_exit(config)
    client = OllamaClient(cfg)
    console.print_json(json.dumps(client.status(), ensure_ascii=False))


@ai_app.command("models")
def ai_models(
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
) -> None:
    """List locally available Ollama models."""
    from above.intelligence.ollama_client import OllamaClient

    cfg = _load_config_or_exit(config)
    client = OllamaClient(cfg)
    models = client.list_models()
    console.print_json(json.dumps(models, ensure_ascii=False))


@ai_app.command("summarize")
def ai_summarize(
    input: str = typer.Option(..., "--input", help="JSON report file to summarize."),
    config: Optional[str] = typer.Option(None, "--config", help="Config YAML path."),
) -> None:
    """Summarize a report using local AI (Ollama)."""
    from above.intelligence.summarizer import summarize_report_file

    cfg = _load_config_or_exit(config)
    try:
        result = summarize_report_file(input, cfg)
    except Exception as exc:
        err_console.print(f"[red]AI summarize failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    console.print(result)
