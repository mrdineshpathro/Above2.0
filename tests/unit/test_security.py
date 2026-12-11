from __future__ import annotations

from pathlib import Path

from scapy.all import Ether, IP, UDP, TCP, SNMP
from scapy.contrib.modbus import ModbusADURequest

from above.core.processor import PacketProcessor
from above.detection.engine import DetectionEngine
from above.detection.rules import get_default_rule_definitions
from above.reporting.csv_report import _safe_cell
from above.reporting.manager import generate_report


def test_snmp_insecure_version_detected():
    proc = PacketProcessor()
    engine = DetectionEngine(get_default_rule_definitions())
    # SNMPv2c (version=1 in scapy)
    pkt = Ether(src="aa:bb:cc:dd:ee:ff")/IP(src="192.168.1.10", dst="192.168.1.20")/UDP(sport=12345,dport=161)/SNMP(version=1, community=b"public", PDU=None)
    meta = proc.process(pkt)
    findings = engine.evaluate(meta)
    assert any(f.rule_id == "snmp-insecure-version" for f in findings)
    # Ensure no credential/community in evidence
    for f in findings:
        assert "public" not in str(f.evidence).lower()
        assert "community" not in str(f.evidence).lower()


def test_modbus_activity_detected():
    proc = PacketProcessor()
    engine = DetectionEngine(get_default_rule_definitions())
    pkt = Ether(src="aa:bb:cc:dd:ee:ff")/IP(src="10.0.0.5", dst="10.0.0.10")/TCP(sport=1234, dport=502)/ModbusADURequest(transId=1, protoId=0, unitId=1)
    meta = proc.process(pkt)
    findings = engine.evaluate(meta)
    assert any(f.rule_id == "modbus-activity" for f in findings)


def test_csv_injection_in_report(tmp_path: Path):
    report = {
        "schema_version": 2, "above_version": "3.0.0", "packets": 1, "protocols": {}, "vlans": {},
        "devices": [{"mac": "=HYPERLINK(\"http://evil\")", "vendor": "+bad", "ips": ["-1.2.3.4"], "names": ["@name"], "packets": 1, "first_seen": "", "last_seen": ""}],
        "findings": [],
    }
    p = generate_report(report, tmp_path / "r.csv", "csv")
    text = p.read_text()
    assert "'=HYPERLINK" in text
    assert "'+bad" in text
    assert "'-1.2.3.4" in text
    assert "'@name" in text


def test_html_escaping(tmp_path: Path):
    report = {
        "schema_version": 2, "above_version": "3.0.0", "generated_at": "now",
        "session": {"name": "<script>alert(1)</script>"},
        "packets": 1, "protocols": {}, "vlans": {},
        "devices": [{"mac": "<b>x</b>", "vendor": "v", "ips": [], "names": [], "device_type": "t", "risk_score": 0, "packets": 0, "last_seen": ""}],
        "findings": [{"rule_id": "r", "severity": "low", "title": "<img onerror=alert(1)>", "affected_segment": "", "confidence": "low", "occurrences": 1, "first_seen": "", "last_seen": "", "evidence": {}}],
        "stats": {},
    }
    p = generate_report(report, tmp_path / "r.html", "html")
    text = p.read_text()
    assert "<script>alert(1)</script>" not in text
    assert "<img onerror=alert(1)>" not in text
    assert "&lt;script&gt;" in text or "&lt;img" in text
