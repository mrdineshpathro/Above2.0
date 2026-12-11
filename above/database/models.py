"""SQLAlchemy models for ABOVE 3.0."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class SessionRow(Base):
    __tablename__ = "sessions"

    id: Mapped[Any] = mapped_column(String(64), primary_key=True)
    name: Mapped[Any] = mapped_column(String(255), nullable=True)
    source_type: Mapped[Any] = mapped_column(String(32), nullable=False, default="pcap")
    source_path: Mapped[Any] = mapped_column(Text, nullable=True)
    interface: Mapped[Any] = mapped_column(String(255), nullable=True)
    started_at: Mapped[Any] = mapped_column(String(64), nullable=False)
    ended_at: Mapped[Any] = mapped_column(String(64), nullable=True)
    duration_seconds: Mapped[Any] = mapped_column(Float, default=0.0)
    total_packets: Mapped[Any] = mapped_column(Integer, default=0)
    total_bytes: Mapped[Any] = mapped_column(Integer, default=0)
    total_devices: Mapped[Any] = mapped_column(Integer, default=0)
    total_findings: Mapped[Any] = mapped_column(Integer, default=0)
    findings_by_severity: Mapped[Any] = mapped_column(JSON, default=dict)
    protocol_counts: Mapped[Any] = mapped_column(JSON, default=dict)
    vlan_counts: Mapped[Any] = mapped_column(JSON, default=dict)
    status: Mapped[Any] = mapped_column(String(32), default="running")
    notes: Mapped[Any] = mapped_column(Text, default="")
    created_at: Mapped[Any] = mapped_column(DateTime(timezone=True), default=utcnow)


class DeviceRow(Base):
    __tablename__ = "devices"

    id: Mapped[Any] = mapped_column(Integer, primary_key=True, autoincrement=True)
    mac: Mapped[Any] = mapped_column(String(32), nullable=False, unique=True, index=True)
    vendor: Mapped[Any] = mapped_column(String(255), default="Unknown")
    device_type: Mapped[Any] = mapped_column(String(64), default="unknown")
    device_type_confidence: Mapped[Any] = mapped_column(String(16), default="low")
    first_seen: Mapped[Any] = mapped_column(String(64), nullable=True)
    last_seen: Mapped[Any] = mapped_column(String(64), nullable=True)
    packet_count: Mapped[Any] = mapped_column(Integer, default=0)
    bytes_seen: Mapped[Any] = mapped_column(Integer, default=0)
    is_trusted: Mapped[Any] = mapped_column(Boolean, default=False)
    risk_score: Mapped[Any] = mapped_column(Integer, default=0)
    risk_reasons: Mapped[Any] = mapped_column(JSON, default=list)
    notes: Mapped[Any] = mapped_column(Text, default="")
    tags: Mapped[Any] = mapped_column(JSON, default=list)
    protocols: Mapped[Any] = mapped_column(JSON, default=list)
    vlans: Mapped[Any] = mapped_column(JSON, default=list)
    hostnames: Mapped[Any] = mapped_column(JSON, default=list)
    updated_at: Mapped[Any] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    addresses = relationship("DeviceAddressRow", back_populates="device", cascade="all, delete-orphan")
    history = relationship("DeviceHistoryRow", back_populates="device", cascade="all, delete-orphan")


class DeviceAddressRow(Base):
    __tablename__ = "device_addresses"
    __table_args__ = (
        UniqueConstraint("device_id", "address", "address_type", name="uq_device_address"),
        Index("ix_device_addresses_address", "address"),
    )

    id: Mapped[Any] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[Any] = mapped_column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    address: Mapped[Any] = mapped_column(String(128), nullable=False)
    address_type: Mapped[Any] = mapped_column(String(16), nullable=False)  # ipv4 / ipv6
    first_seen: Mapped[Any] = mapped_column(String(64), nullable=True)
    last_seen: Mapped[Any] = mapped_column(String(64), nullable=True)

    device = relationship("DeviceRow", back_populates="addresses")


class DeviceHistoryRow(Base):
    __tablename__ = "device_history"

    id: Mapped[Any] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[Any] = mapped_column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    session_id: Mapped[Any] = mapped_column(String(64), ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True)
    observed_at: Mapped[Any] = mapped_column(String(64), nullable=False)
    ip_addresses: Mapped[Any] = mapped_column(JSON, default=list)
    protocols: Mapped[Any] = mapped_column(JSON, default=list)
    packet_count: Mapped[Any] = mapped_column(Integer, default=0)
    bytes_seen: Mapped[Any] = mapped_column(Integer, default=0)

    device = relationship("DeviceRow", back_populates="history")


class FindingRow(Base):
    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_rule_id", "rule_id"),
        Index("ix_findings_severity", "severity"),
        Index("ix_findings_last_seen", "last_seen"),
    )

    id: Mapped[Any] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[Any] = mapped_column(String(64), ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    rule_id: Mapped[Any] = mapped_column(String(128), nullable=False)
    title: Mapped[Any] = mapped_column(String(512), nullable=False)
    description: Mapped[Any] = mapped_column(Text, default="")
    severity: Mapped[Any] = mapped_column(String(16), nullable=False, default="low")
    confidence: Mapped[Any] = mapped_column(String(16), nullable=False, default="medium")
    category: Mapped[Any] = mapped_column(String(64), default="network-observation")
    protocol: Mapped[Any] = mapped_column(String(64), default="unknown")
    first_seen: Mapped[Any] = mapped_column(String(64), nullable=False)
    last_seen: Mapped[Any] = mapped_column(String(64), nullable=False)
    occurrences: Mapped[Any] = mapped_column(Integer, default=1)
    evidence: Mapped[Any] = mapped_column(JSON, default=dict)
    affected_segment: Mapped[Any] = mapped_column(String(128), nullable=True)
    recommended_action: Mapped[Any] = mapped_column(Text, default="")
    false_positive_note: Mapped[Any] = mapped_column(Text, default="")
    source_ips: Mapped[Any] = mapped_column(JSON, default=list)
    source_macs: Mapped[Any] = mapped_column(JSON, default=list)
    acknowledged: Mapped[Any] = mapped_column(Boolean, default=False)
    acknowledged_at: Mapped[Any] = mapped_column(String(64), nullable=True)
    acknowledged_by: Mapped[Any] = mapped_column(String(128), nullable=True)
    created_at: Mapped[Any] = mapped_column(DateTime(timezone=True), default=utcnow)


class FindingEvidenceRow(Base):
    __tablename__ = "finding_evidence"

    id: Mapped[Any] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[Any] = mapped_column(String(64), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    observed_at: Mapped[Any] = mapped_column(String(64), nullable=False)
    summary: Mapped[Any] = mapped_column(Text, default="")
    data: Mapped[Any] = mapped_column(JSON, default=dict)


class DetectionRuleRow(Base):
    __tablename__ = "detection_rules"

    id: Mapped[Any] = mapped_column(String(128), primary_key=True)
    name: Mapped[Any] = mapped_column(String(255), nullable=False)
    description: Mapped[Any] = mapped_column(Text, default="")
    enabled: Mapped[Any] = mapped_column(Boolean, default=True)
    protocol: Mapped[Any] = mapped_column(String(64), default="any")
    severity: Mapped[Any] = mapped_column(String(16), default="low")
    confidence: Mapped[Any] = mapped_column(String(16), default="medium")
    threshold: Mapped[Any] = mapped_column(Integer, default=1)
    window_seconds: Mapped[Any] = mapped_column(Integer, default=60)
    config: Mapped[Any] = mapped_column(JSON, default=dict)
    updated_at: Mapped[Any] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class TrustedDeviceRow(Base):
    __tablename__ = "trusted_devices"

    id: Mapped[Any] = mapped_column(Integer, primary_key=True, autoincrement=True)
    mac: Mapped[Any] = mapped_column(String(32), nullable=False, unique=True, index=True)
    label: Mapped[Any] = mapped_column(String(255), default="")
    added_at: Mapped[Any] = mapped_column(String(64), nullable=False)
    notes: Mapped[Any] = mapped_column(Text, default="")


class BaselineRow(Base):
    __tablename__ = "baselines"

    id: Mapped[Any] = mapped_column(Integer, primary_key=True, autoincrement=True)
    baseline_type: Mapped[Any] = mapped_column(String(64), nullable=False, index=True)  # dhcp, gateway, dns, ipv6_router, vlan
    value: Mapped[Any] = mapped_column(String(255), nullable=False)
    segment: Mapped[Any] = mapped_column(String(128), nullable=True)
    label: Mapped[Any] = mapped_column(String(255), default="")
    created_at: Mapped[Any] = mapped_column(String(64), nullable=False)


class VlanRow(Base):
    __tablename__ = "vlans"
    __table_args__ = (UniqueConstraint("session_id", "vlan_id", name="uq_session_vlan"),)

    id: Mapped[Any] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[Any] = mapped_column(String(64), ForeignKey("sessions.id", ondelete="CASCADE"), nullable=True, index=True)
    vlan_id: Mapped[Any] = mapped_column(Integer, nullable=False)
    packet_count: Mapped[Any] = mapped_column(Integer, default=0)
    first_seen: Mapped[Any] = mapped_column(String(64), nullable=True)
    last_seen: Mapped[Any] = mapped_column(String(64), nullable=True)


class TopologyRelationshipRow(Base):
    __tablename__ = "topology_relationships"

    id: Mapped[Any] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[Any] = mapped_column(String(64), ForeignKey("sessions.id", ondelete="CASCADE"), nullable=True, index=True)
    source_device: Mapped[Any] = mapped_column(String(128), nullable=False)  # MAC or IP
    target_device: Mapped[Any] = mapped_column(String(128), nullable=False)
    relationship_type: Mapped[Any] = mapped_column(String(64), nullable=False)  # arp, lldp, cdp, stp, router
    protocol: Mapped[Any] = mapped_column(String(32), default="")
    confidence: Mapped[Any] = mapped_column(String(16), default="low")
    first_seen: Mapped[Any] = mapped_column(String(64), nullable=True)
    last_seen: Mapped[Any] = mapped_column(String(64), nullable=True)
    evidence: Mapped[Any] = mapped_column(JSON, default=dict)


class ProtocolStatRow(Base):
    __tablename__ = "protocol_statistics"
    __table_args__ = (UniqueConstraint("session_id", "protocol", name="uq_session_protocol"),)

    id: Mapped[Any] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[Any] = mapped_column(String(64), ForeignKey("sessions.id", ondelete="CASCADE"), nullable=False, index=True)
    protocol: Mapped[Any] = mapped_column(String(64), nullable=False)
    packet_count: Mapped[Any] = mapped_column(Integer, default=0)
    byte_count: Mapped[Any] = mapped_column(Integer, default=0)


class TrafficStatRow(Base):
    __tablename__ = "traffic_statistics"

    id: Mapped[Any] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[Any] = mapped_column(String(64), ForeignKey("sessions.id", ondelete="CASCADE"), nullable=False, index=True)
    observed_at: Mapped[Any] = mapped_column(String(64), nullable=False)
    total_packets: Mapped[Any] = mapped_column(Integer, default=0)
    total_bytes: Mapped[Any] = mapped_column(Integer, default=0)
    bandwidth_bps: Mapped[Any] = mapped_column(Float, default=0.0)


class NotificationHistoryRow(Base):
    __tablename__ = "notification_history"

    id: Mapped[Any] = mapped_column(String(64), primary_key=True)
    finding_id: Mapped[Any] = mapped_column(String(64), nullable=True, index=True)
    channel: Mapped[Any] = mapped_column(String(32), nullable=False)
    severity: Mapped[Any] = mapped_column(String(16), default="low")
    title: Mapped[Any] = mapped_column(String(512), default="")
    message: Mapped[Any] = mapped_column(Text, default="")
    status: Mapped[Any] = mapped_column(String(32), default="pending")
    created_at: Mapped[Any] = mapped_column(String(64), nullable=False)
    sent_at: Mapped[Any] = mapped_column(String(64), nullable=True)
    error: Mapped[Any] = mapped_column(Text, nullable=True)
    dedupe_key: Mapped[Any] = mapped_column(String(255), nullable=True)


class ReportRow(Base):
    __tablename__ = "reports"

    id: Mapped[Any] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[Any] = mapped_column(String(64), ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    format: Mapped[Any] = mapped_column(String(16), nullable=False)
    path: Mapped[Any] = mapped_column(Text, nullable=False)
    created_at: Mapped[Any] = mapped_column(String(64), nullable=False)
    metadata_json: Mapped[Any] = mapped_column(JSON, default=dict)


class AiAnalysisRow(Base):
    __tablename__ = "ai_analysis"

    id: Mapped[Any] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[Any] = mapped_column(String(64), ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at: Mapped[Any] = mapped_column(String(64), nullable=False)
    model: Mapped[Any] = mapped_column(String(255), default="")
    prompt_type: Mapped[Any] = mapped_column(String(64), default="summary")
    input_summary: Mapped[Any] = mapped_column(Text, default="")
    response_text: Mapped[Any] = mapped_column(Text, default="")
    status: Mapped[Any] = mapped_column(String(32), default="completed")
    error: Mapped[Any] = mapped_column(Text, nullable=True)


class AppSettingRow(Base):
    __tablename__ = "application_settings"

    key: Mapped[Any] = mapped_column(String(128), primary_key=True)
    value: Mapped[Any] = mapped_column(JSON, default=None)
    updated_at: Mapped[Any] = mapped_column(String(64), nullable=False)


class AuditLogRow(Base):
    __tablename__ = "audit_logs"

    id: Mapped[Any] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[Any] = mapped_column(String(64), nullable=False, index=True)
    actor: Mapped[Any] = mapped_column(String(128), default="system")
    action: Mapped[Any] = mapped_column(String(128), nullable=False)
    resource_type: Mapped[Any] = mapped_column(String(64), default="")
    resource_id: Mapped[Any] = mapped_column(String(128), default="")
    details: Mapped[Any] = mapped_column(JSON, default=dict)


class SchemaMigrationRow(Base):
    __tablename__ = "schema_migrations"

    version: Mapped[Any] = mapped_column(Integer, primary_key=True)
    name: Mapped[Any] = mapped_column(String(255), nullable=False)
    applied_at: Mapped[Any] = mapped_column(String(64), nullable=False)
