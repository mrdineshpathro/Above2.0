from __future__ import annotations

from above.privacy.anonymization import anonymize_ip, anonymize_mac, anonymize_report
from above.privacy.redaction import redact_dict, redact_sensitive_text
from above.reporting.csv_report import _safe_cell


def test_redact_sensitive_text():
    text = "password=secret123 token=abc"
    out = redact_sensitive_text(text)
    assert "secret123" not in out
    assert "abc" not in out
    assert "REDACTED" in out


def test_redact_dict():
    data = {"username": "admin", "password": "secret", "nested": {"token": "abc"}}
    out = redact_dict(data)
    assert out["username"] == "admin"
    assert out["password"] == "***REDACTED***"
    assert out["nested"]["token"] == "***REDACTED***"


def test_anonymize_ip_mac():
    assert anonymize_ip("192.168.1.10") == "192.168.x.x"
    assert anonymize_mac("aa:bb:cc:dd:ee:ff") == "aa:bb:cc:xx:xx:xx"


def test_anonymize_report():
    report = {
        "devices": [{"mac": "aa:bb:cc:dd:ee:ff", "ips": ["10.0.0.1"], "hostnames": ["myhost"]}],
        "findings": [{"source_macs": ["11:22:33:44:55:66"], "source_ips": ["1.2.3.4"], "evidence": {"ip": "1.2.3.4"}}],
    }
    out = anonymize_report(report)
    assert out["anonymized"] is True
    assert out["devices"][0]["mac"] == "aa:bb:cc:xx:xx:xx"
    assert out["devices"][0]["ips"] == ["10.0.x.x"]
    assert out["devices"][0]["hostnames"] == ["host:redacted"]
    assert out["findings"][0]["source_ips"] == ["1.2.x.x"]


def test_csv_formula_injection_protection():
    assert _safe_cell("=SUM(A1:A2)") == "'=SUM(A1:A2)"
    assert _safe_cell("+cmd") == "'+cmd"
    assert _safe_cell("-cmd") == "'-cmd"
    assert _safe_cell("@cmd") == "'@cmd"
    assert _safe_cell("normal") == "normal"
    assert _safe_cell("") == ""
