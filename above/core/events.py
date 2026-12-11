"""Core event and data models for ABOVE 3.0.

These models represent sanitized, metadata-only observations.
They must never carry raw packet payloads or credentials.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal, Optional
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


Severity = Literal["low", "medium", "high", "critical"]
Confidence = Literal["low", "medium", "high"]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().isoformat()


def new_id(prefix: str = "evt") -> str:
    return f"{prefix}-{uuid4().hex[:16]}"


class PacketMeta(BaseModel):
    """Normalized, sanitized metadata extracted from a single packet."""

    model_config = ConfigDict(extra="ignore")

    ts: datetime
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str = "OTHER"
    protocols: list[str] = Field(default_factory=list)
    vlan_id: Optional[int] = None
    length: int = 0
    info: dict[str, Any] = Field(default_factory=dict)

    def to_event(self) -> dict[str, Any]:
        data = self.model_dump(mode="json")
        data["ts"] = self.ts.isoformat()
        return data


class Finding(BaseModel):
    """A defensive security finding / observation."""

    model_config = ConfigDict(extra="ignore")

    id: str = Field(default_factory=lambda: new_id("finding"))
    rule_id: str
    title: str
    description: str = ""
    severity: Severity = "low"
    confidence: Confidence = "medium"
    category: str = "network-observation"
    protocol: str = "unknown"
    first_seen: str
    last_seen: str
    occurrences: int = 1
    evidence: dict[str, Any] = Field(default_factory=dict)
    affected_segment: Optional[str] = None
    recommended_action: str = ""
    false_positive_note: str = ""
    source_ips: list[str] = Field(default_factory=list)
    source_macs: list[str] = Field(default_factory=list)
    acknowledged: bool = False
    acknowledged_at: Optional[str] = None
    acknowledged_by: Optional[str] = None

    def to_siem(self) -> dict[str, Any]:
        """Return a SIEM-friendly flat-ish event."""
        return {
            "event_id": self.id,
            "event_type": "above.security_finding",
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "confidence": self.confidence,
            "category": self.category,
            "protocol": self.protocol,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "occurrences": self.occurrences,
            "affected_segment": self.affected_segment,
            "recommended_action": self.recommended_action,
            "false_positive_note": self.false_positive_note,
            "source_ips": self.source_ips,
            "source_macs": self.source_macs,
            "acknowledged": self.acknowledged,
            "evidence": self.evidence,
        }


class DeviceRecord(BaseModel):
    """Observed network device inventory record."""

    model_config = ConfigDict(extra="ignore")

    mac: str
    vendor: str = "Unknown"
    ips: list[str] = Field(default_factory=list)
    ipv6_addresses: list[str] = Field(default_factory=list)
    hostnames: list[str] = Field(default_factory=list)
    device_type: str = "unknown"
    device_type_confidence: Confidence = "low"
    protocols: list[str] = Field(default_factory=list)
    vlans: list[int] = Field(default_factory=list)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    packet_count: int = 0
    bytes_seen: int = 0
    is_trusted: bool = False
    risk_score: int = 0
    risk_reasons: list[str] = Field(default_factory=list)
    notes: str = ""
    tags: list[str] = Field(default_factory=list)


class SessionSummary(BaseModel):
    """Summary of a monitoring or analysis session."""

    model_config = ConfigDict(extra="ignore")

    id: str = Field(default_factory=lambda: new_id("session"))
    name: Optional[str] = None
    source_type: Literal["pcap", "live", "demo"] = "pcap"
    source_path: Optional[str] = None
    interface: Optional[str] = None
    started_at: str = Field(default_factory=utc_now_iso)
    ended_at: Optional[str] = None
    duration_seconds: float = 0.0
    total_packets: int = 0
    total_bytes: int = 0
    total_devices: int = 0
    total_findings: int = 0
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    protocol_counts: dict[str, int] = Field(default_factory=dict)
    vlan_counts: dict[str, int] = Field(default_factory=dict)
    status: Literal["running", "completed", "failed", "stopped"] = "running"
    notes: str = ""


class AlertRecord(BaseModel):
    """Notification/alert history record."""

    model_config = ConfigDict(extra="ignore")

    id: str = Field(default_factory=lambda: new_id("alert"))
    finding_id: Optional[str] = None
    channel: str
    severity: Severity = "low"
    title: str
    message: str
    status: Literal["pending", "sent", "failed", "suppressed", "test"] = "pending"
    created_at: str = Field(default_factory=utc_now_iso)
    sent_at: Optional[str] = None
    error: Optional[str] = None
    dedupe_key: Optional[str] = None
