from __future__ import annotations

from above.alerts.manager import AlertManager
from above.core.config import AboveConfig
from above.core.events import Finding


def test_alerts_disabled_by_default():
    cfg = AboveConfig()
    assert cfg.alerts.enabled is False
    mgr = AlertManager(cfg, db=None)
    f = Finding(rule_id="arp-conflict", title="t", description="d", severity="high", confidence="medium", first_seen="2026-01-01T00:00:00Z", last_seen="2026-01-01T00:00:00Z")
    res = mgr.notify_finding(f)
    assert res == []


def test_alert_test_no_channels_configured():
    cfg = AboveConfig()
    mgr = AlertManager(cfg, db=None)
    res = mgr.send_test("all")
    assert res["results"] == []
    assert res["configured_channels"] == []
