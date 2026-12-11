"""SQLite storage layer for ABOVE 3.0."""

from __future__ import annotations

import json
import shutil
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from sqlalchemy import create_engine, event, func, select, text
from sqlalchemy.orm import Session, sessionmaker

from above.core.events import DeviceRecord, Finding, SessionSummary, utc_now_iso
from above.core.logger import get_logger
from above.database.models import (
    AiAnalysisRow,
    AppSettingRow,
    AuditLogRow,
    Base,
    BaselineRow,
    DetectionRuleRow,
    DeviceAddressRow,
    DeviceHistoryRow,
    DeviceRow,
    FindingEvidenceRow,
    FindingRow,
    NotificationHistoryRow,
    ProtocolStatRow,
    ReportRow,
    SchemaMigrationRow,
    SessionRow,
    TopologyRelationshipRow,
    TrafficStatRow,
    TrustedDeviceRow,
    VlanRow,
)

logger = get_logger("database.storage")

SCHEMA_VERSION = 1
SCHEMA_NAME = "initial_above3_schema"


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Database:
    """SQLite-backed storage for ABOVE."""

    def __init__(self, path: str | Path, *, echo: bool = False) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.engine = create_engine(
            f"sqlite:///{self.path}",
            echo=echo,
            future=True,
            connect_args={"check_same_thread": False, "timeout": 30},
        )
        self.SessionLocal = sessionmaker(bind=self.engine, expire_on_commit=False, class_=Session)

        # Enable WAL/busy_timeout for better concurrency.
        @event.listens_for(self.engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record):  # noqa: ANN001
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute("PRAGMA journal_mode=WAL")
            except Exception:
                pass
            try:
                cursor.execute("PRAGMA synchronous=NORMAL")
            except Exception:
                pass
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=30000")
            cursor.close()

    def init(self) -> None:
        """Create tables and apply migrations."""
        with self._lock:
            Base.metadata.create_all(self.engine)
            self._ensure_migration()

    def _ensure_migration(self) -> None:
        with self.SessionLocal() as session:
            row = session.get(SchemaMigrationRow, SCHEMA_VERSION)
            if row is None:
                session.add(
                    SchemaMigrationRow(
                        version=SCHEMA_VERSION,
                        name=SCHEMA_NAME,
                        applied_at=_utcnow_iso(),
                    )
                )
                session.commit()

    def close(self) -> None:
        self.engine.dispose()

    # ------------------------------------------------------------------
    # Sessions
    # ------------------------------------------------------------------

    def create_session(self, summary: SessionSummary) -> None:
        with self._lock, self.SessionLocal() as session:
            row = session.get(SessionRow, summary.id)
            if row is None:
                row = SessionRow(id=summary.id)
                session.add(row)
            self._apply_session(row, summary)
            session.commit()

    def update_session(self, summary: SessionSummary) -> None:
        with self._lock, self.SessionLocal() as session:
            row = session.get(SessionRow, summary.id)
            if row is None:
                row = SessionRow(id=summary.id)
                session.add(row)
            self._apply_session(row, summary)
            session.commit()

    def _apply_session(self, row: SessionRow, summary: SessionSummary) -> None:
        row.name = summary.name
        row.source_type = summary.source_type
        row.source_path = summary.source_path
        row.interface = summary.interface
        row.started_at = summary.started_at
        row.ended_at = summary.ended_at
        row.duration_seconds = summary.duration_seconds
        row.total_packets = summary.total_packets
        row.total_bytes = summary.total_bytes
        row.total_devices = summary.total_devices
        row.total_findings = summary.total_findings
        row.findings_by_severity = summary.findings_by_severity
        row.protocol_counts = summary.protocol_counts
        row.vlan_counts = summary.vlan_counts
        row.status = summary.status
        row.notes = summary.notes

    def list_sessions(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self.SessionLocal() as session:
            rows = session.execute(
                select(SessionRow).order_by(SessionRow.created_at.desc()).limit(limit)
            ).scalars().all()
            return [self._session_to_dict(r) for r in rows]

    def get_session(self, session_id: str) -> Optional[dict[str, Any]]:
        with self._lock, self.SessionLocal() as session:
            row = session.get(SessionRow, session_id)
            return self._session_to_dict(row) if row else None

    def delete_session(self, session_id: str) -> bool:
        with self._lock, self.SessionLocal() as session:
            row = session.get(SessionRow, session_id)
            if not row:
                return False
            session.delete(row)
            session.commit()
            return True

    @staticmethod
    def _session_to_dict(row: SessionRow) -> dict[str, Any]:
        return {
            "id": row.id,
            "name": row.name,
            "source_type": row.source_type,
            "source_path": row.source_path,
            "interface": row.interface,
            "started_at": row.started_at,
            "ended_at": row.ended_at,
            "duration_seconds": row.duration_seconds,
            "total_packets": row.total_packets,
            "total_bytes": row.total_bytes,
            "total_devices": row.total_devices,
            "total_findings": row.total_findings,
            "findings_by_severity": row.findings_by_severity or {},
            "protocol_counts": row.protocol_counts or {},
            "vlan_counts": row.vlan_counts or {},
            "status": row.status,
            "notes": row.notes,
        }

    # ------------------------------------------------------------------
    # Devices
    # ------------------------------------------------------------------

    def upsert_device(self, device: DeviceRecord, *, session_id: Optional[str] = None) -> None:
        with self._lock, self.SessionLocal() as session:
            row = session.execute(select(DeviceRow).where(DeviceRow.mac == device.mac.lower())).scalar_one_or_none()
            if row is None:
                row = DeviceRow(mac=device.mac.lower())
                session.add(row)
                session.flush()
            row.vendor = device.vendor or row.vendor or "Unknown"
            row.device_type = device.device_type
            row.device_type_confidence = device.device_type_confidence
            row.first_seen = min(filter(None, [row.first_seen, device.first_seen])) if row.first_seen and device.first_seen else (row.first_seen or device.first_seen)
            row.last_seen = max(filter(None, [row.last_seen, device.last_seen])) if row.last_seen and device.last_seen else (row.last_seen or device.last_seen)
            row.packet_count = max(row.packet_count or 0, device.packet_count)
            row.bytes_seen = max(row.bytes_seen or 0, device.bytes_seen)
            row.is_trusted = bool(device.is_trusted) or bool(row.is_trusted)
            row.risk_score = device.risk_score
            row.risk_reasons = device.risk_reasons
            row.notes = device.notes or row.notes
            row.tags = sorted(set((row.tags or []) + (device.tags or [])))
            row.protocols = sorted(set((row.protocols or []) + (device.protocols or [])))
            row.vlans = sorted(set((row.vlans or []) + (device.vlans or [])))
            row.hostnames = sorted(set((row.hostnames or []) + (device.hostnames or [])))

            session.flush()

            # Addresses
            for ip in device.ips:
                self._upsert_address(session, row.id, ip, "ipv4", device.first_seen, device.last_seen)
            for ip in device.ipv6_addresses:
                self._upsert_address(session, row.id, ip, "ipv6", device.first_seen, device.last_seen)

            # History snapshot (one per session per device).
            if session_id:
                existing = session.execute(
                    select(DeviceHistoryRow).where(
                        DeviceHistoryRow.device_id == row.id,
                        DeviceHistoryRow.session_id == session_id,
                    )
                ).scalar_one_or_none()
                if existing is None:
                    session.add(
                        DeviceHistoryRow(
                            device_id=row.id,
                            session_id=session_id,
                            observed_at=device.last_seen or _utcnow_iso(),
                            ip_addresses=sorted(set(device.ips + device.ipv6_addresses)),
                            protocols=device.protocols,
                            packet_count=device.packet_count,
                            bytes_seen=device.bytes_seen,
                        )
                    )
                else:
                    existing.observed_at = device.last_seen or existing.observed_at
                    existing.ip_addresses = sorted(set(device.ips + device.ipv6_addresses))
                    existing.protocols = device.protocols
                    existing.packet_count = device.packet_count
                    existing.bytes_seen = device.bytes_seen

            session.commit()

    def _upsert_address(self, session: Session, device_id: int, address: str, address_type: str, first_seen: Optional[str], last_seen: Optional[str]) -> None:
        row = session.execute(
            select(DeviceAddressRow).where(
                DeviceAddressRow.device_id == device_id,
                DeviceAddressRow.address == address,
                DeviceAddressRow.address_type == address_type,
            )
        ).scalar_one_or_none()
        if row is None:
            session.add(
                DeviceAddressRow(
                    device_id=device_id,
                    address=address,
                    address_type=address_type,
                    first_seen=first_seen,
                    last_seen=last_seen,
                )
            )
        else:
            row.first_seen = min(filter(None, [row.first_seen, first_seen])) if row.first_seen and first_seen else (row.first_seen or first_seen)
            row.last_seen = max(filter(None, [row.last_seen, last_seen])) if row.last_seen and last_seen else (row.last_seen or last_seen)

    def list_devices(self, limit: int = 500) -> list[dict[str, Any]]:
        with self._lock, self.SessionLocal() as session:
            rows = session.execute(select(DeviceRow).order_by(DeviceRow.last_seen.desc()).limit(limit)).scalars().all()
            result = []
            for row in rows:
                result.append(self._device_to_dict(session, row))
            return result

    def get_device(self, mac: str) -> Optional[dict[str, Any]]:
        with self._lock, self.SessionLocal() as session:
            row = session.execute(select(DeviceRow).where(DeviceRow.mac == mac.lower())).scalar_one_or_none()
            if not row:
                return None
            return self._device_to_dict(session, row)

    def _device_to_dict(self, session: Session, row: DeviceRow) -> dict[str, Any]:
        addrs = session.execute(select(DeviceAddressRow).where(DeviceAddressRow.device_id == row.id)).scalars().all()
        ipv4 = sorted([a.address for a in addrs if a.address_type == "ipv4"])
        ipv6 = sorted([a.address for a in addrs if a.address_type == "ipv6"])
        return {
            "id": row.id,
            "mac": row.mac,
            "vendor": row.vendor,
            "device_type": row.device_type,
            "device_type_confidence": row.device_type_confidence,
            "first_seen": row.first_seen,
            "last_seen": row.last_seen,
            "packet_count": row.packet_count,
            "bytes_seen": row.bytes_seen,
            "is_trusted": row.is_trusted,
            "risk_score": row.risk_score,
            "risk_reasons": row.risk_reasons or [],
            "notes": row.notes or "",
            "tags": row.tags or [],
            "protocols": row.protocols or [],
            "vlans": row.vlans or [],
            "ips": ipv4,
            "ipv6_addresses": ipv6,
            "hostnames": row.hostnames or [],
            "names": row.hostnames or [],
        }

    def set_device_trusted(self, mac: str, trusted: bool, *, label: str = "") -> bool:
        with self._lock, self.SessionLocal() as session:
            row = session.execute(select(DeviceRow).where(DeviceRow.mac == mac.lower())).scalar_one_or_none()
            if row:
                row.is_trusted = trusted
            if trusted:
                existing = session.execute(select(TrustedDeviceRow).where(TrustedDeviceRow.mac == mac.lower())).scalar_one_or_none()
                if existing is None:
                    session.add(TrustedDeviceRow(mac=mac.lower(), label=label, added_at=_utcnow_iso(), notes=""))
            else:
                existing = session.execute(select(TrustedDeviceRow).where(TrustedDeviceRow.mac == mac.lower())).scalar_one_or_none()
                if existing:
                    session.delete(existing)
            session.commit()
            return True

    def list_device_history(self, mac: str, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self.SessionLocal() as session:
            device = session.execute(select(DeviceRow).where(DeviceRow.mac == mac.lower())).scalar_one_or_none()
            if not device:
                return []
            rows = session.execute(
                select(DeviceHistoryRow)
                .where(DeviceHistoryRow.device_id == device.id)
                .order_by(DeviceHistoryRow.id.desc())
                .limit(limit)
            ).scalars().all()
            return [
                {
                    "session_id": r.session_id,
                    "observed_at": r.observed_at,
                    "ip_addresses": r.ip_addresses or [],
                    "protocols": r.protocols or [],
                    "packet_count": r.packet_count,
                    "bytes_seen": r.bytes_seen,
                }
                for r in rows
            ]

    # ------------------------------------------------------------------
    # Findings
    # ------------------------------------------------------------------

    def upsert_finding(self, finding: Finding, *, session_id: Optional[str] = None) -> None:
        with self._lock, self.SessionLocal() as session:
            row = session.get(FindingRow, finding.id)
            if row is None:
                # Try to dedupe by rule_id+title+session (if active) to avoid duplicates.
                q = select(FindingRow).where(
                    FindingRow.rule_id == finding.rule_id,
                    FindingRow.title == finding.title,
                )
                if session_id:
                    q = q.where(FindingRow.session_id == session_id)
                existing = session.execute(q).scalars().first()
                if existing:
                    row = existing
                    row.last_seen = finding.last_seen
                    row.occurrences = finding.occurrences
                    row.evidence = finding.evidence
                    row.source_ips = finding.source_ips
                    row.source_macs = finding.source_macs
                    row.affected_segment = finding.affected_segment
                    row.severity = finding.severity
                    row.confidence = finding.confidence
                    session.commit()
                    return
                row = FindingRow(id=finding.id)
                session.add(row)

            row.session_id = session_id or row.session_id
            row.rule_id = finding.rule_id
            row.title = finding.title
            row.description = finding.description
            row.severity = finding.severity
            row.confidence = finding.confidence
            row.category = finding.category
            row.protocol = finding.protocol
            row.first_seen = finding.first_seen
            row.last_seen = finding.last_seen
            row.occurrences = finding.occurrences
            row.evidence = finding.evidence
            row.affected_segment = finding.affected_segment
            row.recommended_action = finding.recommended_action
            row.false_positive_note = finding.false_positive_note
            row.source_ips = finding.source_ips
            row.source_macs = finding.source_macs
            row.acknowledged = finding.acknowledged
            row.acknowledged_at = finding.acknowledged_at
            row.acknowledged_by = finding.acknowledged_by
            session.commit()

    def list_findings(self, *, severity: Optional[str] = None, session_id: Optional[str] = None, limit: int = 500) -> list[dict[str, Any]]:
        with self._lock, self.SessionLocal() as session:
            q = select(FindingRow)
            if severity:
                q = q.where(FindingRow.severity == severity)
            if session_id:
                q = q.where(FindingRow.session_id == session_id)
            q = q.order_by(FindingRow.last_seen.desc()).limit(limit)
            rows = session.execute(q).scalars().all()
            return [self._finding_to_dict(r) for r in rows]

    def acknowledge_finding(self, finding_id: str, *, actor: str = "user") -> bool:
        with self._lock, self.SessionLocal() as session:
            row = session.get(FindingRow, finding_id)
            if not row:
                return False
            row.acknowledged = True
            row.acknowledged_at = _utcnow_iso()
            row.acknowledged_by = actor
            session.commit()
            return True

    def finding_summary(self, session_id: Optional[str] = None) -> dict[str, Any]:
        findings = self.list_findings(session_id=session_id, limit=10000)
        by_sev: dict[str, int] = {}
        by_rule: dict[str, int] = {}
        for f in findings:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
            by_rule[f["rule_id"]] = by_rule.get(f["rule_id"], 0) + 1
        return {
            "total": len(findings),
            "by_severity": by_sev,
            "by_rule": by_rule,
            "acknowledged": sum(1 for f in findings if f.get("acknowledged")),
            "unacknowledged": sum(1 for f in findings if not f.get("acknowledged")),
        }

    @staticmethod
    def _finding_to_dict(row: FindingRow) -> dict[str, Any]:
        return {
            "id": row.id,
            "session_id": row.session_id,
            "rule_id": row.rule_id,
            "rule": row.rule_id,
            "title": row.title,
            "description": row.description,
            "severity": row.severity,
            "confidence": row.confidence,
            "category": row.category,
            "protocol": row.protocol,
            "first_seen": row.first_seen,
            "last_seen": row.last_seen,
            "occurrences": row.occurrences,
            "evidence": row.evidence or {},
            "affected_segment": row.affected_segment,
            "recommended_action": row.recommended_action,
            "mitigation": row.recommended_action,
            "false_positive_note": row.false_positive_note,
            "source_ips": row.source_ips or [],
            "source_macs": row.source_macs or [],
            "acknowledged": row.acknowledged,
            "acknowledged_at": row.acknowledged_at,
            "acknowledged_by": row.acknowledged_by,
        }

    # ------------------------------------------------------------------
    # Stats / topology / alerts / reports / AI / settings / audit
    # ------------------------------------------------------------------

    def record_protocol_stats(self, session_id: str, protocol_counts: dict[str, int]) -> None:
        with self._lock, self.SessionLocal() as session:
            for proto, count in protocol_counts.items():
                row = session.execute(
                    select(ProtocolStatRow).where(ProtocolStatRow.session_id == session_id, ProtocolStatRow.protocol == proto)
                ).scalar_one_or_none()
                if row is None:
                    session.add(ProtocolStatRow(session_id=session_id, protocol=proto, packet_count=int(count)))
                else:
                    row.packet_count = int(count)
            session.commit()

    def record_traffic_snapshot(self, *, session_id: str, total_packets: int, total_bytes: int, bandwidth_bps: float) -> None:
        with self._lock, self.SessionLocal() as session:
            session.add(
                TrafficStatRow(
                    session_id=session_id,
                    observed_at=_utcnow_iso(),
                    total_packets=int(total_packets),
                    total_bytes=int(total_bytes),
                    bandwidth_bps=float(bandwidth_bps),
                )
            )
            session.commit()

    def add_topology_relationship(self, *, session_id: Optional[str], source: str, target: str, relationship_type: str, protocol: str = "", confidence: str = "low", evidence: Optional[dict[str, Any]] = None) -> None:
        with self._lock, self.SessionLocal() as session:
            session.add(
                TopologyRelationshipRow(
                    session_id=session_id,
                    source_device=source,
                    target_device=target,
                    relationship_type=relationship_type,
                    protocol=protocol,
                    confidence=confidence,
                    first_seen=_utcnow_iso(),
                    last_seen=_utcnow_iso(),
                    evidence=evidence or {},
                )
            )
            session.commit()

    def list_topology_relationships(self, session_id: Optional[str] = None, limit: int = 1000) -> list[dict[str, Any]]:
        with self._lock, self.SessionLocal() as session:
            q = select(TopologyRelationshipRow)
            if session_id:
                q = q.where(TopologyRelationshipRow.session_id == session_id)
            rows = session.execute(q.order_by(TopologyRelationshipRow.id.desc()).limit(limit)).scalars().all()
            return [
                {
                    "source": r.source_device,
                    "target": r.target_device,
                    "type": r.relationship_type,
                    "protocol": r.protocol,
                    "confidence": r.confidence,
                    "first_seen": r.first_seen,
                    "last_seen": r.last_seen,
                    "evidence": r.evidence or {},
                }
                for r in rows
            ]

    def add_notification(self, record: dict[str, Any]) -> None:
        with self._lock, self.SessionLocal() as session:
            row = NotificationHistoryRow(
                id=record["id"],
                finding_id=record.get("finding_id"),
                channel=record["channel"],
                severity=record.get("severity", "low"),
                title=record.get("title", ""),
                message=record.get("message", ""),
                status=record.get("status", "pending"),
                created_at=record.get("created_at", _utcnow_iso()),
                sent_at=record.get("sent_at"),
                error=record.get("error"),
                dedupe_key=record.get("dedupe_key"),
            )
            session.add(row)
            session.commit()

    def list_notifications(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock, self.SessionLocal() as session:
            rows = session.execute(
                select(NotificationHistoryRow).order_by(NotificationHistoryRow.created_at.desc()).limit(limit)
            ).scalars().all()
            return [
                {
                    "id": r.id,
                    "finding_id": r.finding_id,
                    "channel": r.channel,
                    "severity": r.severity,
                    "title": r.title,
                    "message": r.message,
                    "status": r.status,
                    "created_at": r.created_at,
                    "sent_at": r.sent_at,
                    "error": r.error,
                }
                for r in rows
            ]

    def add_report_record(self, *, report_id: str, session_id: Optional[str], fmt: str, path: str, metadata: Optional[dict[str, Any]] = None) -> None:
        with self._lock, self.SessionLocal() as session:
            session.add(
                ReportRow(
                    id=report_id,
                    session_id=session_id,
                    format=fmt,
                    path=path,
                    created_at=_utcnow_iso(),
                    metadata_json=metadata or {},
                )
            )
            session.commit()

    def list_reports(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self.SessionLocal() as session:
            rows = session.execute(select(ReportRow).order_by(ReportRow.created_at.desc()).limit(limit)).scalars().all()
            return [
                {"id": r.id, "session_id": r.session_id, "format": r.format, "path": r.path, "created_at": r.created_at, "metadata": r.metadata_json or {}}
                for r in rows
            ]

    def record_ai_analysis(self, *, session_id: Optional[str], model: str, prompt_type: str, input_summary: str, response_text: str, status: str = "completed", error: Optional[str] = None) -> None:
        with self._lock, self.SessionLocal() as session:
            session.add(
                AiAnalysisRow(
                    session_id=session_id,
                    created_at=_utcnow_iso(),
                    model=model,
                    prompt_type=prompt_type,
                    input_summary=input_summary[:4000],
                    response_text=response_text[:20000],
                    status=status,
                    error=error,
                )
            )
            session.commit()

    def list_ai_analyses(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self.SessionLocal() as session:
            rows = session.execute(select(AiAnalysisRow).order_by(AiAnalysisRow.id.desc()).limit(limit)).scalars().all()
            return [
                {
                    "id": r.id,
                    "session_id": r.session_id,
                    "created_at": r.created_at,
                    "model": r.model,
                    "prompt_type": r.prompt_type,
                    "status": r.status,
                    "response_text": r.response_text,
                    "error": r.error,
                }
                for r in rows
            ]

    def set_setting(self, key: str, value: Any) -> None:
        with self._lock, self.SessionLocal() as session:
            row = session.get(AppSettingRow, key)
            if row is None:
                row = AppSettingRow(key=key)
                session.add(row)
            row.value = value
            row.updated_at = _utcnow_iso()
            session.commit()

    def get_setting(self, key: str, default: Any = None) -> Any:
        with self._lock, self.SessionLocal() as session:
            row = session.get(AppSettingRow, key)
            return row.value if row else default

    def add_audit_log(self, *, action: str, actor: str = "system", resource_type: str = "", resource_id: str = "", details: Optional[dict[str, Any]] = None) -> None:
        with self._lock, self.SessionLocal() as session:
            session.add(
                AuditLogRow(
                    created_at=_utcnow_iso(),
                    actor=actor,
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id,
                    details=details or {},
                )
            )
            session.commit()

    def list_audit_logs(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock, self.SessionLocal() as session:
            rows = session.execute(select(AuditLogRow).order_by(AuditLogRow.id.desc()).limit(limit)).scalars().all()
            return [
                {
                    "id": r.id,
                    "created_at": r.created_at,
                    "actor": r.actor,
                    "action": r.action,
                    "resource_type": r.resource_type,
                    "resource_id": r.resource_id,
                    "details": r.details or {},
                }
                for r in rows
            ]

    # ------------------------------------------------------------------
    # Maintenance
    # ------------------------------------------------------------------

    def status(self) -> dict[str, Any]:
        with self._lock, self.SessionLocal() as session:
            def count(model) -> int:  # noqa: ANN001
                return int(session.execute(select(func.count()).select_from(model)).scalar() or 0)

            return {
                "path": str(self.path),
                "exists": self.path.exists(),
                "size_bytes": self.path.stat().st_size if self.path.exists() else 0,
                "schema_version": SCHEMA_VERSION,
                "sessions": count(SessionRow),
                "devices": count(DeviceRow),
                "findings": count(FindingRow),
                "notifications": count(NotificationHistoryRow),
                "reports": count(ReportRow),
                "audit_logs": count(AuditLogRow),
            }

    def backup(self, backup_dir: str | Path) -> Path:
        backup_path = Path(backup_dir)
        backup_path.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = backup_path / f"above-backup-{ts}.db"
        with self._lock:
            # Use SQLite online backup API.
            src = sqlite3.connect(str(self.path))
            dst = sqlite3.connect(str(dest))
            try:
                src.backup(dst)
            finally:
                dst.close()
                src.close()
        return dest

    def restore(self, backup_file: str | Path) -> None:
        src = Path(backup_file)
        if not src.exists():
            raise FileNotFoundError(f"Backup file not found: {src}")
        with self._lock:
            self.close()
            # Remove WAL/SHM sidecar files to avoid mixing state with restored DB.
            for suffix in ("-wal", "-shm"):
                sidecar = Path(str(self.path) + suffix)
                if sidecar.exists():
                    sidecar.unlink()
            shutil.copy2(src, self.path)
            # Caller should create a new Database instance after restore.

    def cleanup(self, *, retention_days: int = 30, max_findings: int = 50000, max_events: int = 500000, vacuum: bool = True) -> dict[str, int]:
        cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
        cutoff_iso = cutoff.isoformat()
        deleted: dict[str, int] = {}
        with self._lock, self.SessionLocal() as session:
            # Old sessions (and cascade will handle children where configured).
            old_sessions = session.execute(select(SessionRow).where(SessionRow.started_at < cutoff_iso)).scalars().all()
            for row in old_sessions:
                session.delete(row)
            deleted["sessions"] = len(old_sessions)

            # Old findings
            old_findings = session.execute(select(FindingRow).where(FindingRow.last_seen < cutoff_iso)).scalars().all()
            for row in old_findings:
                session.delete(row)
            deleted["findings"] = len(old_findings)

            # Old audit logs / notifications
            old_notifs = session.execute(select(NotificationHistoryRow).where(NotificationHistoryRow.created_at < cutoff_iso)).scalars().all()
            for row in old_notifs:
                session.delete(row)
            deleted["notifications"] = len(old_notifs)

            old_audit = session.execute(select(AuditLogRow).where(AuditLogRow.created_at < cutoff_iso)).scalars().all()
            for row in old_audit:
                session.delete(row)
            deleted["audit_logs"] = len(old_audit)

            session.commit()

        if vacuum:
            with self._lock:
                with self.engine.connect() as conn:
                    conn.execution_options(isolation_level="AUTOCOMMIT").execute(text("VACUUM"))
        return deleted
