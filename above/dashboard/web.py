"""FastAPI web dashboard for ABOVE 3.0."""

from __future__ import annotations

import asyncio
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect, Form
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from above import __version__
from above.core.config import AboveConfig, load_config
from above.core.logger import get_logger
from above.database.storage import Database

logger = get_logger("dashboard.web")

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"


def _get_db(cfg: AboveConfig) -> Database:
    db = Database(cfg.db_path)
    db.init()
    return db


def _base_context(request: Request, cfg: AboveConfig, *, title: str, active: str) -> dict[str, Any]:
    return {
        "request": request,
        "title": title,
        "active": active,
        "version": __version__,
        "project_name": "ABOVE 3.0",
        "tagline": "See Beyond the Packets",
        "links": {
            "github": "https://github.com/mrdineshpathro",
            "instagram": "https://www.instagram.com/mr_dineshpatro",
            "support": "https://buymeacoffee.com/mrdineshpathro",
            "repo": "https://github.com/mrdineshpathro/Above2.0",
        },
        "cfg": cfg,
    }


def _load_report_from_pcap(path: str) -> dict[str, Any]:
    from above.core.session import AnalysisSession

    cfg = load_config()
    session = AnalysisSession(cfg, db=None)
    return session.analyze_pcap(path, persist=False)


def _demo_report() -> dict[str, Any]:
    from above.dashboard.terminal import _demo_report as demo
    return demo()


def create_app(config: Optional[AboveConfig] = None, *, demo: bool = False, pcap_path: Optional[str] = None) -> FastAPI:
    cfg = config or load_config()
    app = FastAPI(title="ABOVE 3.0", version=__version__, docs_url=None, redoc_url=None)
    app.state.cfg = cfg
    app.state.demo = demo
    app.state.pcap_path = pcap_path
    app.state.demo_report = None

    # Preload report data if requested.
    if pcap_path:
        try:
            app.state.demo_report = _load_report_from_pcap(pcap_path)
        except Exception as exc:
            logger.warning("Failed to preload PCAP: %s", exc)
    elif demo:
        app.state.demo_report = _demo_report()

    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    def db() -> Database:
        return _get_db(cfg)

    def get_report_data() -> dict[str, Any]:
        # If we have a preloaded report (demo or pcap), use it.
        if app.state.demo_report is not None:
            return app.state.demo_report
        # Otherwise build from latest DB session.
        try:
            d = db()
            sessions = d.list_sessions(limit=1)
            if not sessions:
                return _demo_report() if demo else {
                    "session": {}, "packets": 0, "protocols": {}, "vlans": {}, "devices": [], "findings": [], "stats": {},
                    "first_seen": None, "last_seen": None, "above_version": __version__,
                }
            s = sessions[0]
            return {
                "schema_version": 2,
                "above_version": __version__,
                "session": s,
                "packets": s.get("total_packets", 0),
                "first_seen": s.get("started_at"),
                "last_seen": s.get("ended_at"),
                "protocols": s.get("protocol_counts", {}),
                "vlans": s.get("vlan_counts", {}),
                "devices": d.list_devices(limit=1000),
                "findings": d.list_findings(session_id=s["id"], limit=1000),
                "stats": {},
            }
        except Exception as exc:
            logger.warning("Failed to load dashboard data: %s", exc)
            return _demo_report()

    # ------------------------------------------------------------------
    # Pages
    # ------------------------------------------------------------------

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request):
        report = get_report_data()
        ctx = _base_context(request, cfg, title="Overview", active="overview")
        ctx["report"] = report
        ctx["summary"] = _summary_cards(report)
        return templates.TemplateResponse(request, "pages/overview.html", ctx)

    @app.get("/monitoring", response_class=HTMLResponse)
    async def monitoring(request: Request):
        report = get_report_data()
        ctx = _base_context(request, cfg, title="Live Monitoring", active="monitoring")
        ctx["report"] = report
        ctx["summary"] = _summary_cards(report)
        return templates.TemplateResponse(request, "pages/monitoring.html", ctx)

    @app.get("/devices", response_class=HTMLResponse)
    async def devices_page(request: Request):
        report = get_report_data()
        ctx = _base_context(request, cfg, title="Devices", active="devices")
        ctx["devices"] = report.get("devices", [])
        ctx["summary"] = _summary_cards(report)
        return templates.TemplateResponse(request, "pages/devices.html", ctx)

    @app.get("/findings", response_class=HTMLResponse)
    async def findings_page(request: Request):
        report = get_report_data()
        ctx = _base_context(request, cfg, title="Findings", active="findings")
        ctx["findings"] = report.get("findings", [])
        ctx["summary"] = _summary_cards(report)
        return templates.TemplateResponse(request, "pages/findings.html", ctx)

    @app.get("/protocols", response_class=HTMLResponse)
    async def protocols_page(request: Request):
        report = get_report_data()
        ctx = _base_context(request, cfg, title="Protocols", active="protocols")
        ctx["protocols"] = report.get("protocols", {})
        ctx["vlans"] = report.get("vlans", {})
        ctx["summary"] = _summary_cards(report)
        return templates.TemplateResponse(request, "pages/protocols.html", ctx)

    @app.get("/vlans", response_class=HTMLResponse)
    async def vlans_page(request: Request):
        report = get_report_data()
        ctx = _base_context(request, cfg, title="VLANs", active="vlans")
        ctx["vlans"] = report.get("vlans", {})
        ctx["devices"] = report.get("devices", [])
        ctx["summary"] = _summary_cards(report)
        return templates.TemplateResponse(request, "pages/vlans.html", ctx)

    @app.get("/topology", response_class=HTMLResponse)
    async def topology_page(request: Request):
        report = get_report_data()
        ctx = _base_context(request, cfg, title="Topology", active="topology")
        ctx["devices"] = report.get("devices", [])
        ctx["relationships"] = _build_topology(report)
        ctx["summary"] = _summary_cards(report)
        return templates.TemplateResponse(request, "pages/topology.html", ctx)

    @app.get("/sessions", response_class=HTMLResponse)
    async def sessions_page(request: Request):
        d = db()
        sessions = d.list_sessions(limit=200)
        report = get_report_data()
        ctx = _base_context(request, cfg, title="Sessions", active="sessions")
        ctx["sessions"] = sessions
        ctx["summary"] = _summary_cards(report)
        return templates.TemplateResponse(request, "pages/sessions.html", ctx)

    @app.get("/ai", response_class=HTMLResponse)
    async def ai_page(request: Request):
        report = get_report_data()
        ctx = _base_context(request, cfg, title="AI Assistant", active="ai")
        ctx["summary"] = _summary_cards(report)
        ctx["ai_enabled"] = cfg.ai.enabled
        ctx["ai_endpoint"] = cfg.ai.endpoint
        ctx["ai_model"] = cfg.ai.model
        # Check status safely.
        ai_status = {"reachable": False, "models": [], "error": "AI not checked"}
        try:
            from above.intelligence.ollama_client import OllamaClient
            ai_status = OllamaClient(cfg).status()
        except Exception as exc:
            ai_status = {"reachable": False, "models": [], "error": str(exc)}
        ctx["ai_status"] = ai_status
        return templates.TemplateResponse(request, "pages/ai.html", ctx)

    @app.get("/reports", response_class=HTMLResponse)
    async def reports_page(request: Request):
        d = db()
        reports = d.list_reports(limit=200)
        ctx = _base_context(request, cfg, title="Reports", active="reports")
        ctx["reports"] = reports
        ctx["summary"] = _summary_cards(get_report_data())
        return templates.TemplateResponse(request, "pages/reports.html", ctx)

    @app.get("/notifications", response_class=HTMLResponse)
    async def notifications_page(request: Request):
        d = db()
        notifications = d.list_notifications(limit=200)
        ctx = _base_context(request, cfg, title="Notifications", active="notifications")
        ctx["notifications"] = notifications
        ctx["summary"] = _summary_cards(get_report_data())
        return templates.TemplateResponse(request, "pages/notifications.html", ctx)

    @app.get("/rules", response_class=HTMLResponse)
    async def rules_page(request: Request):
        from above.detection.rules import get_default_rule_definitions
        rules = [r.model_dump(mode="json") for r in get_default_rule_definitions()]
        ctx = _base_context(request, cfg, title="Rules", active="rules")
        ctx["rules"] = rules
        ctx["summary"] = _summary_cards(get_report_data())
        return templates.TemplateResponse(request, "pages/rules.html", ctx)

    @app.get("/plugins", response_class=HTMLResponse)
    async def plugins_page(request: Request):
        from above.plugins.manager import PluginManager
        mgr = PluginManager(cfg)
        plugins = mgr.discover()
        ctx = _base_context(request, cfg, title="Plugins", active="plugins")
        ctx["plugins"] = plugins
        ctx["summary"] = _summary_cards(get_report_data())
        return templates.TemplateResponse(request, "pages/plugins.html", ctx)

    @app.get("/settings", response_class=HTMLResponse)
    async def settings_page(request: Request):
        ctx = _base_context(request, cfg, title="Settings", active="settings")
        # Redact secrets for display
        data = cfg.model_dump(mode="json")
        _redact(data)
        ctx["config_data"] = data
        ctx["summary"] = _summary_cards(get_report_data())
        return templates.TemplateResponse(request, "pages/settings.html", ctx)

    @app.get("/health", response_class=HTMLResponse)
    async def health_page(request: Request):
        from above.core.doctor import run_doctor
        health = run_doctor(cfg)
        ctx = _base_context(request, cfg, title="System Health", active="health")
        ctx["health"] = health
        ctx["summary"] = _summary_cards(get_report_data())
        return templates.TemplateResponse(request, "pages/health.html", ctx)

    @app.get("/docs", response_class=HTMLResponse)
    async def docs_page(request: Request):
        ctx = _base_context(request, cfg, title="Documentation", active="docs")
        ctx["summary"] = _summary_cards(get_report_data())
        return templates.TemplateResponse(request, "pages/docs.html", ctx)

    # ------------------------------------------------------------------
    # API endpoints
    # ------------------------------------------------------------------

    @app.get("/api/health")
    async def api_health():
        from above.core.doctor import run_doctor
        return run_doctor(cfg)

    @app.get("/api/summary")
    async def api_summary():
        report = get_report_data()
        return _summary_cards(report)

    @app.get("/api/report")
    async def api_report():
        return get_report_data()

    @app.get("/api/devices")
    async def api_devices():
        return get_report_data().get("devices", [])

    @app.get("/api/findings")
    async def api_findings():
        return get_report_data().get("findings", [])

    @app.get("/api/sessions")
    async def api_sessions():
        return db().list_sessions(limit=200)

    @app.get("/api/protocols")
    async def api_protocols():
        return get_report_data().get("protocols", {})

    @app.get("/api/vlans")
    async def api_vlans():
        return get_report_data().get("vlans", {})

    @app.get("/api/topology")
    async def api_topology():
        return {"relationships": _build_topology(get_report_data())}

    @app.post("/api/findings/{finding_id}/ack")
    async def api_ack_finding(finding_id: str):
        ok = db().acknowledge_finding(finding_id, actor="web-user")
        if not ok:
            return JSONResponse({"ok": False, "error": "Finding not found"}, status_code=404)
        return {"ok": True, "finding_id": finding_id}

    @app.post("/api/ai/summarize")
    async def api_ai_summarize():
        try:
            from above.intelligence.summarizer import summarize_report
            report = get_report_data()
            summary = summarize_report(report, cfg)
            return {"ok": True, "summary": summary}
        except Exception as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=503)

    @app.post("/api/alerts/test")
    async def api_alerts_test():
        from above.alerts.manager import AlertManager
        mgr = AlertManager(cfg, db=db())
        return mgr.send_test("all")

    # ------------------------------------------------------------------
    # WebSocket for live stats
    # ------------------------------------------------------------------

    @app.websocket("/ws/monitor")
    async def ws_monitor(ws: WebSocket):
        await ws.accept()
        try:
            while True:
                report = get_report_data()
                payload = {
                    "type": "stats",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "summary": _summary_cards(report),
                    "protocols": report.get("protocols", {}),
                    "recent_findings": (report.get("findings", []) or [])[-10:],
                }
                await ws.send_text(json.dumps(payload, ensure_ascii=False))
                await asyncio.sleep(max(1, int(cfg.dashboard.refresh_seconds)))
        except WebSocketDisconnect:
            return
        except Exception:
            try:
                await ws.close()
            except Exception:
                pass

    return app


def _summary_cards(report: dict[str, Any]) -> dict[str, Any]:
    findings = report.get("findings", []) or []
    devices = report.get("devices", []) or []
    sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        s = str(f.get("severity", "low")).lower()
        sev[s] = sev.get(s, 0) + 1
    trusted = sum(1 for d in devices if d.get("is_trusted"))
    unknown = sum(1 for d in devices if not d.get("is_trusted"))
    return {
        "packets": report.get("packets", 0),
        "devices": len(devices),
        "trusted_devices": trusted,
        "unknown_devices": unknown,
        "findings": len(findings),
        "critical": sev.get("critical", 0),
        "high": sev.get("high", 0),
        "medium": sev.get("medium", 0),
        "low": sev.get("low", 0),
        "vlans": len((report.get("vlans") or {})),
        "protocols": len((report.get("protocols") or {})),
        "bytes": (report.get("stats") or {}).get("total_bytes", 0),
        "status": (report.get("session") or {}).get("status", "unknown"),
    }


def _build_topology(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Build simple topology relationships from observed device data."""
    devices = report.get("devices", []) or []
    rels: list[dict[str, Any]] = []
    # Create a local segment node per VLAN.
    vlans = sorted({v for d in devices for v in (d.get("vlans") or [])})
    for vlan in vlans:
        rels.append({"source": f"vlan:{vlan}", "target": "network", "type": "segment", "protocol": "VLAN", "confidence": "high"})
    for d in devices:
        mac = d.get("mac")
        if not mac:
            continue
        label = mac
        # Connect device to VLANs
        for vlan in (d.get("vlans") or []):
            rels.append({"source": label, "target": f"vlan:{vlan}", "type": "member", "protocol": "VLAN", "confidence": "high"})
        # Connect device to IPs (evidence-based observation)
        for ip in (d.get("ips") or [])[:3]:
            rels.append({"source": label, "target": ip, "type": "observed-ip", "protocol": "ARP/IP", "confidence": "high"})
        # Infrastructure hints
        dtype = d.get("device_type")
        if dtype in {"router", "switch", "network-infrastructure", "dhcp-server"}:
            rels.append({"source": label, "target": "network", "type": "infrastructure", "protocol": ",".join((d.get("protocols") or [])[:3]), "confidence": d.get("device_type_confidence", "low")})
    return rels[:500]


def _redact(obj: Any) -> None:
    sensitive = {"bot_token", "webhook_url", "password", "secret_key", "password_hash"}
    if isinstance(obj, dict):
        for k, v in list(obj.items()):
            if k in sensitive and v:
                obj[k] = "***REDACTED***"
            else:
                _redact(v)
    elif isinstance(obj, list):
        for item in obj:
            _redact(item)


def run_web_dashboard(config: Optional[AboveConfig] = None, *, host: str = "127.0.0.1", port: int = 8080, demo: bool = False, pcap_path: Optional[str] = None) -> None:
    import uvicorn

    cfg = config or load_config()
    app = create_app(cfg, demo=demo, pcap_path=pcap_path)
    uvicorn.run(app, host=host, port=port, log_level="info")
