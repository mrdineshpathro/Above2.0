from __future__ import annotations

from pathlib import Path

from above.core.events import DeviceRecord, Finding, SessionSummary
from above.database.storage import Database


def test_database_init_and_status(tmp_path: Path):
    db = Database(tmp_path / "test.db")
    db.init()
    st = db.status()
    assert st["sessions"] == 0
    assert st["devices"] == 0
    db.close()


def test_session_and_finding_persistence(tmp_path: Path):
    db = Database(tmp_path / "test.db")
    db.init()
    s = SessionSummary(name="test", source_type="pcap")
    db.create_session(s)
    f = Finding(rule_id="arp-conflict", title="t", description="d", severity="medium", confidence="medium", first_seen="2026-01-01T00:00:00Z", last_seen="2026-01-01T00:00:00Z")
    db.upsert_finding(f, session_id=s.id)
    sessions = db.list_sessions()
    findings = db.list_findings(session_id=s.id)
    assert len(sessions) == 1
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "arp-conflict"
    db.close()


def test_device_upsert_and_history(tmp_path: Path):
    db = Database(tmp_path / "test.db")
    db.init()
    s = SessionSummary(name="test")
    db.create_session(s)
    d = DeviceRecord(mac="aa:bb:cc:dd:ee:ff", vendor="Acme", ips=["192.168.1.1"], hostnames=["h1"], protocols=["ARP"], first_seen="2026-01-01T00:00:00Z", last_seen="2026-01-01T00:00:00Z")
    db.upsert_device(d, session_id=s.id)
    devices = db.list_devices()
    assert len(devices) == 1
    assert devices[0]["mac"] == "aa:bb:cc:dd:ee:ff"
    assert "192.168.1.1" in devices[0]["ips"]
    hist = db.list_device_history("aa:bb:cc:dd:ee:ff")
    assert len(hist) == 1
    db.close()


def test_acknowledge_finding(tmp_path: Path):
    db = Database(tmp_path / "test.db")
    db.init()
    f = Finding(rule_id="arp-conflict", title="t", description="d", severity="medium", confidence="medium", first_seen="2026-01-01T00:00:00Z", last_seen="2026-01-01T00:00:00Z")
    db.upsert_finding(f)
    ok = db.acknowledge_finding(f.id, actor="tester")
    assert ok is True
    findings = db.list_findings()
    assert findings[0]["acknowledged"] is True
    db.close()


def test_backup_and_restore(tmp_path: Path):
    db_path = tmp_path / "test.db"
    db = Database(db_path)
    db.init()
    s = SessionSummary(name="test")
    db.create_session(s)
    backup = db.backup(tmp_path / "backups")
    assert backup.exists()

    # Modify: add another session
    s2 = SessionSummary(name="test2")
    db.create_session(s2)
    assert len(db.list_sessions()) == 2
    db.close()

    # Restore from backup (should bring back 1 session)
    db2 = Database(db_path)
    db2.restore(backup)

    db3 = Database(db_path)
    db3.init()
    sessions = db3.list_sessions()
    assert len(sessions) == 1
    db3.close()
