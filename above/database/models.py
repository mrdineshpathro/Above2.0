"""SQLAlchemy models for ABOVE 3.0."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class SessionRow(Base):
    __tablename__ = "sessions"

    id = Column(String(64), primary_key=True)
    name = Column(String(255), nullable=True)
    source_type = Column(String(32), nullable=False, default="pcap")
    source_path = Column(Text, nullable=True)
    interface = Column(String(255), nullable=True)
    started_at = Column(String(64), nullable=False)
    ended_at = Column(String(64), nullable=True)
    duration_seconds = Column(Float, default=0.0)
    total_packets = Column(Integer, default=0)
    total_bytes = Column(Integer, default=0)
    total_devices = Column(Integer, default=0)
    total_findings = Column(Integer, default=0)
    findings_by_severity = Column(JSON, default=dict)
    protocol_counts = Column(JSON, default=dict)
    vlan_counts = Column(JSON, default=dict)
    status = Column(String(32), default="running")
    notes = Column(Text, default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)


class DeviceRow(Base):
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, autoincrement=True)
    mac = Column(String(32), nullable=False, unique=True, index=True)
    vendor = Column(String(255), default="Unknown")
    device_type = Column(String(64), default="unknown")
    device_type_confidence = Column(String(16), default="low")
    first_seen = Column(String(64), nullable=True)
    last_seen = Column(String(64), nullable=True)
    packet_count = Column(Integer, default=0)
    bytes_seen = Column(Integer, default=0)
    is_trusted = Column(Boolean, default=False)
    risk_score = Column(Integer, default=0)
    risk_reasons = Column(JSON, default=list)
    notes = Column(Text, default="")
    tags = Column(JSON, default=list)
    protocols = Column(JSON, default=list)
    vlans = Column(JSON, default=list)
    hostnames = Column(JSON, default=list)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    addresses = relationship("DeviceAddressRow", back_populates="device", cascade="all, delete-orphan")
    history = relationship("DeviceHistoryRow", back_populates="device", cascade="all, delete-orphan")


class DeviceAddressRow(Base):
    __tablename__ = "device_addresses"
    __table_args__ = (
        UniqueConstraint("device_id", "address", "address_type", name="uq_device_address"),
        Index("ix_device_addresses_address", "address"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    address = Column(String(128), nullable=False)
    address_type = Column(String(16), nullable=False)  # ipv4 / ipv6
    first_seen = Column(String(64), nullable=True)
    last_seen = Column(String(64), nullable=True)

    device = relationship("DeviceRow", back_populates="addresses")


class DeviceHistoryRow(Base):
    __tablename__ = "device_history"

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    session_id = Column(String(64), ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True)
    observed_at = Column(String(64), nullable=False)
    ip_addresses = Column(JSON, default=list)
    protocols = Column(JSON, default=list)
    packet_count = Column(Integer, default=0)
    bytes_seen = Column(Integer, default=0)

    device = relationship("DeviceRow", back_populates="history")


class FindingRow(Base):
    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_rule_id", "rule_id"),
        Index("ix_findings_severity", "severity"),
        Index("ix_findings_last_seen", "last_seen"),
    )

    id = Column(String(64), primary_key=True)
    session_id = Column(String(64), ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    rule_id = Column(String(128), nullable=False)
    title = Column(String(512), nullable=False)
    description = Column(Text, default="")
    severity = Column(String(16), nullable=False, default="low")
    confidence = Column(String(16), nullable=False, default="medium")
    category = Column(String(64), default="network-observation")
    protocol = Column(String(64), default="unknown")
    first_seen = Column(String(64), nullable=False)
    last_seen = Column(String(64), nullable=False)
    occurrences = Column(Integer, default=1)
    evidence = Column(JSON, default=dict)
    affected_segment = Column(String(128), nullable=True)
    recommended_action = Column(Text, default="")
    false_positive_note = Column(Text, default="")
    source_ips = Column(JSON, default=list)
    source_macs = Column(JSON, default=list)
    acknowledged = Column(Boolean, default=False)
    acknowledged_at = Column(String(64), nullable=True)
    acknowledged_by = Column(String(128), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class FindingEvidenceRow(Base):
    __tablename__ = "finding_evidence"

    id = Column(Integer, primary_key=True, autoincrement=True)
    finding_id = Column(String(64), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    observed_at = Column(String(64), nullable=False)
    summary = Column(Text, default="")
    data = Column(JSON, default=dict)


class DetectionRuleRow(Base):
    __tablename__ = "detection_rules"

    id = Column(String(128), primary_key=True)
    name = Column(String(255), nullable=False)
    description = Column(Text, default="")
    enabled = Column(Boolean, default=True)
    protocol = Column(String(64), default="any")
    severity = Column(String(16), default="low")
    confidence = Column(String(16), default="medium")
    threshold = Column(Integer, default=1)
    window_seconds = Column(Integer, default=60)
    config = Column(JSON, default=dict)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class TrustedDeviceRow(Base):
    __tablename__ = "trusted_devices"

    id = Column(Integer, primary_key=True, autoincrement=True)
    mac = Column(String(32), nullable=False, unique=True, index=True)
    label = Column(String(255), default="")
    added_at = Column(String(64), nullable=False)
    notes = Column(Text, default="")


class BaselineRow(Base):
    __tablename__ = "baselines"

    id = Column(Integer, primary_key=True, autoincrement=True)
    baseline_type = Column(String(64), nullable=False, index=True)  # dhcp, gateway, dns, ipv6_router, vlan
    value = Column(String(255), nullable=False)
    segment = Column(String(128), nullable=True)
    label = Column(String(255), default="")
    created_at = Column(String(64), nullable=False)


class VlanRow(Base):
    __tablename__ = "vlans"
    __table_args__ = (UniqueConstraint("session_id", "vlan_id", name="uq_session_vlan"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), ForeignKey("sessions.id", ondelete="CASCADE"), nullable=True, index=True)
    vlan_id = Column(Integer, nullable=False)
    packet_count = Column(Integer, default=0)
    first_seen = Column(String(64), nullable=True)
    last_seen = Column(String(64), nullable=True)


class TopologyRelationshipRow(Base):
    __tablename__ = "topology_relationships"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), ForeignKey("sessions.id", ondelete="CASCADE"), nullable=True, index=True)
    source_device = Column(String(128), nullable=False)  # MAC or IP
    target_device = Column(String(128), nullable=False)
    relationship_type = Column(String(64), nullable=False)  # arp, lldp, cdp, stp, router
    protocol = Column(String(32), default="")
    confidence = Column(String(16), default="low")
    first_seen = Column(String(64), nullable=True)
    last_seen = Column(String(64), nullable=True)
    evidence = Column(JSON, default=dict)


class ProtocolStatRow(Base):
    __tablename__ = "protocol_statistics"
    __table_args__ = (UniqueConstraint("session_id", "protocol", name="uq_session_protocol"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), ForeignKey("sessions.id", ondelete="CASCADE"), nullable=False, index=True)
    protocol = Column(String(64), nullable=False)
    packet_count = Column(Integer, default=0)
    byte_count = Column(Integer, default=0)


class TrafficStatRow(Base):
    __tablename__ = "traffic_statistics"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), ForeignKey("sessions.id", ondelete="CASCADE"), nullable=False, index=True)
    observed_at = Column(String(64), nullable=False)
    total_packets = Column(Integer, default=0)
    total_bytes = Column(Integer, default=0)
    bandwidth_bps = Column(Float, default=0.0)


class NotificationHistoryRow(Base):
    __tablename__ = "notification_history"

    id = Column(String(64), primary_key=True)
    finding_id = Column(String(64), nullable=True, index=True)
    channel = Column(String(32), nullable=False)
    severity = Column(String(16), default="low")
    title = Column(String(512), default="")
    message = Column(Text, default="")
    status = Column(String(32), default="pending")
    created_at = Column(String(64), nullable=False)
    sent_at = Column(String(64), nullable=True)
    error = Column(Text, nullable=True)
    dedupe_key = Column(String(255), nullable=True)


class ReportRow(Base):
    __tablename__ = "reports"

    id = Column(String(64), primary_key=True)
    session_id = Column(String(64), ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    format = Column(String(16), nullable=False)
    path = Column(Text, nullable=False)
    created_at = Column(String(64), nullable=False)
    metadata_json = Column(JSON, default=dict)


class AiAnalysisRow(Base):
    __tablename__ = "ai_analysis"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at = Column(String(64), nullable=False)
    model = Column(String(255), default="")
    prompt_type = Column(String(64), default="summary")
    input_summary = Column(Text, default="")
    response_text = Column(Text, default="")
    status = Column(String(32), default="completed")
    error = Column(Text, nullable=True)


class AppSettingRow(Base):
    __tablename__ = "application_settings"

    key = Column(String(128), primary_key=True)
    value = Column(JSON, default=None)
    updated_at = Column(String(64), nullable=False)


class AuditLogRow(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    created_at = Column(String(64), nullable=False, index=True)
    actor = Column(String(128), default="system")
    action = Column(String(128), nullable=False)
    resource_type = Column(String(64), default="")
    resource_id = Column(String(128), default="")
    details = Column(JSON, default=dict)


class SchemaMigrationRow(Base):
    __tablename__ = "schema_migrations"

    version = Column(Integer, primary_key=True)
    name = Column(String(255), nullable=False)
    applied_at = Column(String(64), nullable=False)
