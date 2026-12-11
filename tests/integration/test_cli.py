from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from scapy.all import ARP, Ether, wrpcap


def _run(args: list[str], cwd: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "above", *args], capture_output=True, text=True, cwd=cwd)


def test_cli_version():
    r = _run(["--version"])
    assert r.returncode == 0
    assert "ABOVE" in r.stdout


def test_cli_help():
    r = _run(["--help"])
    assert r.returncode == 0
    assert "analyze" in r.stdout
    assert "dashboard" in r.stdout


def test_cli_analyze_pcap(tmp_path: Path):
    pcap = tmp_path / "t.pcap"
    wrpcap(str(pcap), [Ether(src="00:11:22:33:44:55")/ARP(psrc="192.168.1.1", hwsrc="00:11:22:33:44:55")])
    out = tmp_path / "out.json"
    r = _run(["analyze", "--input", str(pcap), "--report", str(out), "--no-db"])
    assert r.returncode == 0, r.stdout + r.stderr
    data = json.loads(out.read_text())
    assert data["packets"] == 1
    assert len(data["devices"]) == 1


def test_cli_rules_list():
    r = _run(["rules", "list"])
    assert r.returncode == 0
    assert "arp-conflict" in r.stdout


def test_cli_config_validate(tmp_path: Path):
    from above.core.config import save_default_config
    cfg = tmp_path / "c.yaml"
    save_default_config(cfg)
    r = _run(["config", "validate", str(cfg)])
    assert r.returncode == 0
    assert "valid" in r.stdout.lower()


def test_cli_ai_status_graceful():
    r = _run(["ai", "status"])
    # Should not crash; may be unreachable.
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert "reachable" in data
