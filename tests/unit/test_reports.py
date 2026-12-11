from __future__ import annotations

import json
from pathlib import Path

from above.reporting.manager import generate_report


def _sample_report():
    return {
        "schema_version": 2,
        "above_version": "3.0.0",
        "generated_at": "2026-01-01T00:00:00Z",
        "session": {"id": "s1", "name": "test", "source_type": "pcap", "status": "completed"},
        "packets": 10,
        "first_seen": "2026-01-01T00:00:00Z",
        "last_seen": "2026-01-01T00:00:10Z",
        "protocols": {"ARP": 2, "DNS": 1},
        "vlans": {"10": 1},
        "devices": [{"mac": "aa:bb:cc:dd:ee:ff", "vendor": "Acme", "ips": ["192.168.1.1"], "names": ["host1"], "device_type": "endpoint", "risk_score": 5, "packets": 3, "first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-01-01T00:00:10Z"}],
        "findings": [{"id": "f1", "rule_id": "arp-conflict", "severity": "medium", "confidence": "medium", "title": "ARP conflict", "description": "desc", "affected_segment": "global", "evidence": {"ip": "192.168.1.1"}, "recommended_action": "fix", "false_positive_note": "maybe fp", "occurrences": 1, "first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-01-01T00:00:10Z"}],
        "stats": {"total_bytes": 1000},
    }


def test_generate_json(tmp_path: Path):
    p = generate_report(_sample_report(), tmp_path / "r.json", "json")
    data = json.loads(p.read_text())
    assert data["packets"] == 10


def test_generate_csv(tmp_path: Path):
    p = generate_report(_sample_report(), tmp_path / "r.csv", "csv")
    text = p.read_text()
    assert "mac" in text
    assert "aa:bb:cc:dd:ee:ff" in text


def test_generate_html(tmp_path: Path):
    p = generate_report(_sample_report(), tmp_path / "r.html", "html")
    text = p.read_text()
    assert "ABOVE 3.0 Security Report" in text
    assert "ARP conflict" in text


def test_generate_pdf(tmp_path: Path):
    p = generate_report(_sample_report(), tmp_path / "r.pdf", "pdf")
    assert p.exists()
    assert p.stat().st_size > 1000


def test_generate_markdown(tmp_path: Path):
    p = generate_report(_sample_report(), tmp_path / "r.md", "markdown")
    text = p.read_text()
    assert "# ABOVE 3.0 Security Report" in text
    assert "ARP conflict" in text


def test_generate_jsonl(tmp_path: Path):
    p = generate_report(_sample_report(), tmp_path / "r.jsonl", "jsonl")
    lines = p.read_text().strip().splitlines()
    assert len(lines) >= 3  # session + device + finding
    rec = json.loads(lines[0])
    assert rec["record_type"] == "session_summary"


def test_generate_syslog(tmp_path: Path):
    p = generate_report(_sample_report(), tmp_path / "r.log", "syslog")
    text = p.read_text()
    assert "arp-conflict" in text


def test_anonymized_report(tmp_path: Path):
    p = generate_report(_sample_report(), tmp_path / "r.json", "json", anonymize=True)
    data = json.loads(p.read_text())
    assert data["anonymized"] is True
    assert data["devices"][0]["mac"] == "aa:bb:cc:xx:xx:xx"
