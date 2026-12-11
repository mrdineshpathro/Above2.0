"""Environment and dependency checks for ABOVE 3.0."""

from __future__ import annotations

import os
import platform
import shutil
import sys
from pathlib import Path
from typing import Any

from above import __version__


def _check(name: str, ok: bool, details: str, warn: bool = False) -> dict[str, Any]:
    if ok:
        status = "ok"
    elif warn:
        status = "warn"
    else:
        status = "fail"
    return {"name": name, "status": status, "details": details}


def run_doctor(config: Any = None) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    # Python
    py_ok = sys.version_info >= (3, 11)
    checks.append(_check("python", py_ok, f"{platform.python_version()} ({sys.executable})"))

    # Core deps
    for mod, label in [
        ("scapy", "scapy"),
        ("rich", "rich"),
        ("typer", "typer"),
        ("pydantic", "pydantic"),
        ("yaml", "pyyaml"),
        ("sqlalchemy", "sqlalchemy"),
        ("psutil", "psutil"),
    ]:
        try:
            __import__(mod)
            checks.append(_check(label, True, "installed"))
        except Exception as exc:
            checks.append(_check(label, False, f"missing ({exc})"))

    # Optional deps
    for mod, label in [
        ("textual", "textual (dashboard)"),
        ("fastapi", "fastapi (web dashboard)"),
        ("uvicorn", "uvicorn (web dashboard)"),
        ("jinja2", "jinja2 (web dashboard)"),
        ("reportlab", "reportlab (PDF reports)"),
        ("sklearn", "scikit-learn (ML)"),
        ("httpx", "httpx (AI/alerts)"),
    ]:
        try:
            __import__(mod)
            checks.append(_check(label, True, "installed"))
        except Exception:
            checks.append(_check(label, False, "not installed (optional)", warn=True))

    # Scapy capabilities
    try:
        from scapy.all import conf  # noqa: F401

        checks.append(_check("scapy-conf", True, "scapy loaded"))
    except Exception as exc:
        checks.append(_check("scapy-conf", False, f"scapy failed to load: {exc}"))

    # Interface discovery
    try:
        from above.core.interfaces import list_interfaces

        ifaces = list_interfaces()
        checks.append(_check("interfaces", True, f"{len(ifaces)} interface(s) detected"))
    except Exception as exc:
        checks.append(_check("interfaces", False, f"interface discovery failed: {exc}", warn=True))

    # Capture privilege hint
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    checks.append(
        _check(
            "capture-privileges",
            is_root,
            "running as root" if is_root else "not root (offline PCAP analysis works; live capture needs root/CAP_NET_RAW)",
            warn=not is_root,
        )
    )

    # tcpdump/libpcap presence (optional)
    tcpdump = shutil.which("tcpdump")
    checks.append(_check("tcpdump", bool(tcpdump), tcpdump or "not found (optional)", warn=not bool(tcpdump)))

    # Data dir / DB
    if config is not None:
        try:
            data_dir = Path(config.data_dir)
            data_dir.mkdir(parents=True, exist_ok=True)
            test_path = data_dir / ".write_test"
            test_path.write_text("ok", encoding="utf-8")
            test_path.unlink(missing_ok=True)
            checks.append(_check("data-dir", True, str(data_dir)))
        except Exception as exc:
            checks.append(_check("data-dir", False, f"not writable: {exc}"))

        try:
            db_path = config.db_path
            db_path.parent.mkdir(parents=True, exist_ok=True)
            checks.append(_check("database-path", True, str(db_path)))
        except Exception as exc:
            checks.append(_check("database-path", False, f"{exc}"))

    # Ollama (optional)
    if config is not None and getattr(config.ai, "enabled", False):
        try:
            import httpx

            r = httpx.get(f"{config.ai.endpoint.rstrip('/')}/api/tags", timeout=2.0)
            if r.status_code == 200:
                checks.append(_check("ollama", True, f"reachable at {config.ai.endpoint}"))
            else:
                checks.append(_check("ollama", False, f"HTTP {r.status_code} from {config.ai.endpoint}", warn=True))
        except Exception as exc:
            checks.append(_check("ollama", False, f"not reachable: {exc}", warn=True))
    else:
        checks.append(_check("ollama", True, "disabled (optional)", warn=False))

    # Platform
    checks.append(_check("platform", True, f"{platform.system()} {platform.release()} ({platform.machine()})"))

    # Overall
    required_fail = any(c["status"] == "fail" and c["name"] in {"python", "scapy", "rich", "typer", "pydantic", "pyyaml", "sqlalchemy"} for c in checks)
    ok = not required_fail
    return {"ok": ok, "version": __version__, "checks": checks}
