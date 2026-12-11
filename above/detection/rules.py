"""YAML-based detection rule loading and validation.

Rules are declarative configuration for built-in detectors.
No executable code, expressions, or shell commands are permitted.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from above.core.exceptions import RuleError
from above.core.logger import get_logger

logger = get_logger("detection.rules")

ALLOWED_RULE_KEYS = {
    "id",
    "name",
    "description",
    "enabled",
    "protocol",
    "severity",
    "confidence",
    "threshold",
    "window_seconds",
    "network_segment",
    "approved_devices",
    "approved_ips",
    "approved_macs",
    "alert_cooldown_seconds",
    "remediation",
    "false_positive_guidance",
    "tags",
    "category",
    "metadata",
}

# Explicitly forbidden keys that could be abused for code execution.
FORBIDDEN_KEYS = {
    "python",
    "exec",
    "eval",
    "command",
    "shell",
    "subprocess",
    "import",
    "code",
    "lambda",
    "expression",
    "expr",
}


class RuleDefinition(BaseModel):
    """Declarative detection rule configuration."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    description: str = ""
    enabled: bool = True
    protocol: str = "any"
    severity: str = "low"
    confidence: str = "medium"
    threshold: int = Field(default=1, ge=1, le=1_000_000)
    window_seconds: int = Field(default=60, ge=1, le=86400)
    network_segment: Optional[str] = None
    approved_devices: list[str] = Field(default_factory=list)
    approved_ips: list[str] = Field(default_factory=list)
    approved_macs: list[str] = Field(default_factory=list)
    alert_cooldown_seconds: int = Field(default=60, ge=0, le=86400)
    remediation: str = ""
    false_positive_guidance: str = ""
    tags: list[str] = Field(default_factory=list)
    category: str = "network-observation"
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        v = value.strip()
        if not v:
            raise ValueError("rule id cannot be empty")
        allowed = set("abcdefghijklmnopqrstuvwxyz0123456789-_.:")
        if any(ch not in allowed for ch in v.lower()):
            raise ValueError(f"rule id contains unsupported characters: {v!r}")
        return v

    @field_validator("severity")
    @classmethod
    def _validate_severity(cls, value: str) -> str:
        v = value.lower().strip()
        if v not in {"low", "medium", "high", "critical"}:
            raise ValueError(f"invalid severity: {value!r}")
        return v

    @field_validator("confidence")
    @classmethod
    def _validate_confidence(cls, value: str) -> str:
        v = value.lower().strip()
        if v not in {"low", "medium", "high"}:
            raise ValueError(f"invalid confidence: {value!r}")
        return v


class RuleSet(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = 1
    rules: list[RuleDefinition] = Field(default_factory=list)


def _check_forbidden_keys(data: Any, *, path: str = "root") -> None:
    if isinstance(data, dict):
        for key, value in data.items():
            key_lower = str(key).lower()
            if key_lower in FORBIDDEN_KEYS:
                raise RuleError(f"Forbidden key {key!r} in rule file at {path}")
            _check_forbidden_keys(value, path=f"{path}.{key}")
    elif isinstance(data, list):
        for i, item in enumerate(data):
            _check_forbidden_keys(item, path=f"{path}[{i}]")


def load_rules_file(path: str | Path) -> list[RuleDefinition]:
    """Load and validate a YAML rule file."""
    p = Path(path)
    try:
        raw_text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuleError(f"Cannot read rule file {p}: {exc}") from exc

    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise RuleError(f"Invalid YAML in {p}: {exc}") from exc

    if data is None:
        return []
    _check_forbidden_keys(data)

    rules: list[RuleDefinition] = []
    if isinstance(data, dict):
        # Accept either {"rules": [...]} or a single rule mapping.
        if "rules" in data:
            payload = data["rules"]
            if not isinstance(payload, list):
                raise RuleError(f"'rules' must be a list in {p}")
            for idx, item in enumerate(payload):
                if not isinstance(item, dict):
                    raise RuleError(f"Rule entry {idx} in {p} must be a mapping")
                rules.append(_parse_rule(item, source=p, index=idx))
        elif "id" in data:
            rules.append(_parse_rule(data, source=p, index=0))
        else:
            raise RuleError(f"Unrecognized rule file structure in {p}")
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            if not isinstance(item, dict):
                raise RuleError(f"Rule entry {idx} in {p} must be a mapping")
            rules.append(_parse_rule(item, source=p, index=idx))
    else:
        raise RuleError(f"Unsupported rule file format in {p}")

    return rules


def _parse_rule(data: dict[str, Any], *, source: Path, index: int) -> RuleDefinition:
    unknown = set(data.keys()) - ALLOWED_RULE_KEYS
    if unknown:
        raise RuleError(f"Unknown rule keys {sorted(unknown)!r} in {source} (rule index {index})")
    try:
        return RuleDefinition.model_validate(data)
    except Exception as exc:
        raise RuleError(f"Invalid rule in {source} (index {index}): {exc}") from exc


def load_rules_from_dir(path: str | Path) -> list[RuleDefinition]:
    """Load all YAML rule files from a directory (sorted by filename)."""
    p = Path(path)
    if not p.exists():
        return []
    if not p.is_dir():
        raise RuleError(f"Rules path is not a directory: {p}")
    rules: list[RuleDefinition] = []
    for file in sorted(p.glob("*.y*ml")):
        rules.extend(load_rules_file(file))
    return rules


def rules_to_dicts(rules: list[RuleDefinition]) -> list[dict[str, Any]]:
    return [r.model_dump(mode="json") for r in rules]


def get_default_rule_definitions() -> list[RuleDefinition]:
    """Built-in default detection rules.

    These provide configurable thresholds for the built-in detectors.
    """
    defs: list[dict[str, Any]] = [
        {
            "id": "arp-conflict",
            "name": "ARP IP/MAC Conflict",
            "description": "Detects when multiple MAC addresses claim the same IPv4 address in the observed segment.",
            "enabled": True,
            "protocol": "ARP",
            "severity": "medium",
            "confidence": "medium",
            "threshold": 1,
            "window_seconds": 300,
            "alert_cooldown_seconds": 120,
            "category": "address-conflict",
            "remediation": "Check DHCP leases, static IP assignments, and switch port records for the affected address. Confirm whether the change is an authorized failover or device replacement.",
            "false_positive_guidance": "Legitimate VRRP/HSRP failover, DHCP reassignment, or device replacement can trigger this observation. Use segment/VLAN context and trusted device records.",
        },
        {
            "id": "duplicate-ip",
            "name": "Duplicate IP Assignment Indicator",
            "description": "Detects repeated ARP conflicts suggesting duplicate IPv4 assignment on the same segment.",
            "enabled": True,
            "protocol": "ARP",
            "severity": "high",
            "confidence": "medium",
            "threshold": 2,
            "window_seconds": 600,
            "alert_cooldown_seconds": 120,
            "category": "address-conflict",
            "remediation": "Identify both MAC owners, validate DHCP/static config, and isolate the conflicting host if unauthorized.",
            "false_positive_guidance": "Rapid legitimate failover can appear similar; verify timing and authorized redundancy behavior.",
        },
        {
            "id": "unauthorized-dhcp-server",
            "name": "Unauthorized DHCP Server Observation",
            "description": "Detects DHCP server responses from sources not in the configured trusted DHCP server baseline.",
            "enabled": True,
            "protocol": "DHCP",
            "severity": "high",
            "confidence": "medium",
            "threshold": 1,
            "window_seconds": 300,
            "approved_ips": [],
            "alert_cooldown_seconds": 120,
            "category": "rogue-service",
            "remediation": "Verify the DHCP server is authorized. If not, locate the source port and block rogue DHCP service. Enable DHCP snooping where supported.",
            "false_positive_guidance": "Redundant authorized DHCP servers are normal. Add approved DHCP servers to trusted baseline/profile.",
        },
        {
            "id": "multiple-dhcp-servers",
            "name": "Multiple DHCP Servers Observed",
            "description": "Detects multiple DHCP servers responding in the same observed context.",
            "enabled": True,
            "protocol": "DHCP",
            "severity": "low",
            "confidence": "low",
            "threshold": 2,
            "window_seconds": 600,
            "approved_ips": [],
            "alert_cooldown_seconds": 300,
            "category": "rogue-service",
            "remediation": "Confirm all observed DHCP servers are authorized for this segment/VLAN. Use DHCP snooping and trusted server baselines.",
            "false_positive_guidance": "Enterprise networks may legitimately use redundant DHCP servers. This is an observation, not proof of compromise.",
        },
        {
            "id": "dns-anomaly",
            "name": "DNS Metadata Anomaly",
            "description": "Detects suspicious DNS query metadata patterns (very long names, high-entropy labels, unusual volume).",
            "enabled": True,
            "protocol": "DNS",
            "severity": "medium",
            "confidence": "low",
            "threshold": 5,
            "window_seconds": 120,
            "alert_cooldown_seconds": 120,
            "category": "dns-anomaly",
            "remediation": "Review DNS logs and the source host. Validate whether the queried domains are legitimate. Investigate for tunneling or DGA-like behavior only with corroborating evidence.",
            "false_positive_guidance": "CDNs, security tools, and legitimate long domain names can trigger this rule. Treat as a lead.",
        },
        {
            "id": "network-flood",
            "name": "Network Flood Indicator",
            "description": "Detects unusually high packet rates from a source or for a protocol within a short window.",
            "enabled": True,
            "protocol": "any",
            "severity": "medium",
            "confidence": "low",
            "threshold": 500,
            "window_seconds": 10,
            "alert_cooldown_seconds": 60,
            "category": "traffic-anomaly",
            "remediation": "Identify the source and protocol. Check whether it is expected (backup, scan approved by policy, multicast storm). Apply rate limiting or port isolation if malicious.",
            "false_positive_guidance": "Backups, software updates, and legitimate broadcast/multicast traffic can produce bursts.",
        },
        {
            "id": "unexpected-ipv6-router",
            "name": "Unexpected IPv6 Router Advertisement",
            "description": "Detects IPv6 Router Advertisement sources not present in the trusted router baseline.",
            "enabled": True,
            "protocol": "ICMPv6",
            "severity": "high",
            "confidence": "medium",
            "threshold": 1,
            "window_seconds": 300,
            "approved_ips": [],
            "alert_cooldown_seconds": 120,
            "category": "rogue-service",
            "remediation": "Validate RA source against network design. If unauthorized, investigate for rogue IPv6 router advertisement and enable RA Guard where possible.",
            "false_positive_guidance": "Legitimate redundant routers may advertise. Add approved router IPs/MACs to baseline.",
        },
        {
            "id": "multiple-ipv6-routers",
            "name": "Multiple IPv6 Router Advertisers Observed",
            "description": "Detects multiple IPv6 router advertisers in the same observed context.",
            "enabled": True,
            "protocol": "ICMPv6",
            "severity": "low",
            "confidence": "low",
            "threshold": 2,
            "window_seconds": 600,
            "approved_ips": [],
            "alert_cooldown_seconds": 300,
            "category": "routing-observation",
            "remediation": "Verify router advertisements against the network design. Confirm each router is authorized for the segment.",
            "false_positive_guidance": "Redundant routers are common. This observation alone is not evidence of compromise.",
        },
        {
            "id": "unknown-device",
            "name": "Unknown Device Observed",
            "description": "Alerts when a previously unseen device appears and is not in the trusted inventory baseline.",
            "enabled": True,
            "protocol": "any",
            "severity": "low",
            "confidence": "high",
            "threshold": 1,
            "window_seconds": 3600,
            "alert_cooldown_seconds": 3600,
            "category": "asset-observation",
            "remediation": "Identify the device by MAC/vendor/hostname/port context. Add to trusted inventory if authorized, or investigate further.",
            "false_positive_guidance": "New legitimate devices, guest devices, and transient virtual interfaces can appear.",
        },
        {
            "id": "unexpected-vlan",
            "name": "Unexpected VLAN Activity",
            "description": "Detects VLAN IDs not present in the configured expected VLAN set.",
            "enabled": True,
            "protocol": "VLAN",
            "severity": "medium",
            "confidence": "medium",
            "threshold": 1,
            "window_seconds": 300,
            "alert_cooldown_seconds": 300,
            "category": "network-segmentation",
            "remediation": "Validate the VLAN ID against network design. Investigate trunk/native VLAN configuration if unexpected.",
            "false_positive_guidance": "Newly provisioned VLANs or capture points on trunks can reveal expected but unlisted VLANs.",
        },
        {
            "id": "unencrypted-protocol",
            "name": "Unencrypted Protocol Usage",
            "description": "Warns when cleartext/legacy management protocols are observed (metadata only; no credential extraction).",
            "enabled": True,
            "protocol": "any",
            "severity": "low",
            "confidence": "high",
            "threshold": 1,
            "window_seconds": 300,
            "alert_cooldown_seconds": 600,
            "category": "hygiene",
            "remediation": "Prefer encrypted alternatives (SNMPv3, SSH, HTTPS, secure management protocols). Restrict legacy protocols to trusted management segments.",
            "false_positive_guidance": "Some legacy or OT environments require these protocols; document compensating controls.",
        },
        {
            "id": "traffic-anomaly",
            "name": "Statistical Traffic Anomaly",
            "description": "Detects traffic volume/rate deviations from the observed baseline for a session.",
            "enabled": True,
            "protocol": "any",
            "severity": "low",
            "confidence": "low",
            "threshold": 3,
            "window_seconds": 60,
            "alert_cooldown_seconds": 120,
            "category": "traffic-anomaly",
            "remediation": "Review traffic composition and source hosts. Correlate with change windows or known events before escalating.",
            "false_positive_guidance": "Benign bursts and scheduled jobs can cause statistical deviations.",
        },
        {
            "id": "cdp-exposure",
            "name": "CDP Configuration Exposure",
            "description": "Observes CDP frames that disclose infrastructure metadata; flags unexpected or overly exposed CDP usage.",
            "enabled": True,
            "protocol": "CDP",
            "severity": "low",
            "confidence": "high",
            "threshold": 1,
            "window_seconds": 300,
            "alert_cooldown_seconds": 600,
            "category": "information-exposure",
            "remediation": "Disable CDP on untrusted/access ports where not required. Restrict to management segments and document exceptions (e.g. VoIP).",
            "false_positive_guidance": "CDP may be intentionally enabled for operations or VoIP; verify port role.",
        },
        {
            "id": "lldp-exposure",
            "name": "LLDP Configuration Exposure",
            "description": "Observes LLDP frames that disclose infrastructure metadata.",
            "enabled": True,
            "protocol": "LLDP",
            "severity": "low",
            "confidence": "high",
            "threshold": 1,
            "window_seconds": 300,
            "alert_cooldown_seconds": 600,
            "category": "information-exposure",
            "remediation": "Disable LLDP on untrusted ports where not required. Limit LLDP-MED to VoIP segments as needed.",
            "false_positive_guidance": "LLDP is often legitimate for network management and VoIP.",
        },
        {
            "id": "stp-topology-change",
            "name": "STP Topology Change Observation",
            "description": "Detects STP topology changes/root bridge changes that may indicate instability or misconfiguration.",
            "enabled": True,
            "protocol": "STP",
            "severity": "medium",
            "confidence": "medium",
            "threshold": 2,
            "window_seconds": 120,
            "alert_cooldown_seconds": 120,
            "category": "topology-change",
            "remediation": "Check switch logs for topology change notifications, new links, or rogue switches. Enable BPDU Guard/Root Guard where appropriate.",
            "false_positive_guidance": "Normal link up/down events and maintenance can cause topology changes.",
        },
        {
            "id": "hsrp-observation",
            "name": "HSRP Redundancy Observation",
            "description": "Observes HSRP state/priority patterns that may indicate misconfiguration or unexpected failover.",
            "enabled": True,
            "protocol": "HSRP",
            "severity": "medium",
            "confidence": "low",
            "threshold": 1,
            "window_seconds": 300,
            "alert_cooldown_seconds": 300,
            "category": "redundancy-observation",
            "remediation": "Verify HSRP group members, priorities, and authentication configuration. Ensure only authorized routers participate.",
            "false_positive_guidance": "Normal failover during maintenance can produce HSRP state changes.",
        },
        {
            "id": "vrrp-observation",
            "name": "VRRP Redundancy Observation",
            "description": "Observes VRRP announcements with unexpected parameters or multiple masters in context.",
            "enabled": True,
            "protocol": "VRRP",
            "severity": "medium",
            "confidence": "low",
            "threshold": 1,
            "window_seconds": 300,
            "alert_cooldown_seconds": 300,
            "category": "redundancy-observation",
            "remediation": "Verify VRRP group membership, priorities, and authentication. Investigate unexpected masters.",
            "false_positive_guidance": "Legitimate failover can briefly show multiple masters.",
        },
        {
            "id": "ospf-anomaly",
            "name": "OSPF Configuration Anomaly",
            "description": "Observes OSPF metadata that may indicate misconfiguration (unexpected auth state/area changes).",
            "enabled": True,
            "protocol": "OSPF",
            "severity": "medium",
            "confidence": "low",
            "threshold": 1,
            "window_seconds": 300,
            "alert_cooldown_seconds": 300,
            "category": "routing-observation",
            "remediation": "Validate OSPF neighbor, area, and authentication settings against network design. Do not expose OSPF on untrusted segments.",
            "false_positive_guidance": "Planned routing changes and new neighbors can appear during maintenance.",
        },
        {
            "id": "bgp-event",
            "name": "BGP Session Event",
            "description": "Observes BGP session activity; flags unexpected peers or repeated session events.",
            "enabled": True,
            "protocol": "BGP",
            "severity": "medium",
            "confidence": "low",
            "threshold": 1,
            "window_seconds": 300,
            "alert_cooldown_seconds": 300,
            "category": "routing-observation",
            "remediation": "Validate BGP peer identity and AS numbers against expected configuration. Confirm session resets are planned.",
            "false_positive_guidance": "BGP session resets can occur during maintenance or upstream changes.",
        },
        {
            "id": "snmp-insecure-version",
            "name": "Insecure SNMP Version Observed",
            "description": "Observes SNMPv1/v2c usage (cleartext community-based security model).",
            "enabled": True,
            "protocol": "SNMP",
            "severity": "medium",
            "confidence": "high",
            "threshold": 1,
            "window_seconds": 300,
            "alert_cooldown_seconds": 600,
            "category": "hygiene",
            "remediation": "Migrate to SNMPv3 with authentication and privacy. Restrict SNMP access to management networks and authorized hosts.",
            "false_positive_guidance": "Legacy devices may only support SNMPv1/v2c; document compensating controls.",
        },
        {
            "id": "modbus-activity",
            "name": "Modbus Protocol Activity",
            "description": "Observes Modbus/TCP activity which may indicate OT/ICS traffic exposure.",
            "enabled": True,
            "protocol": "Modbus",
            "severity": "medium",
            "confidence": "high",
            "threshold": 1,
            "window_seconds": 300,
            "alert_cooldown_seconds": 300,
            "category": "ot-observation",
            "remediation": "Ensure Modbus traffic is limited to authorized OT segments and monitoring systems. Use segmentation and access controls.",
            "false_positive_guidance": "Authorized ICS monitoring and operations will generate Modbus traffic.",
        },
        {
            "id": "unexpected-gateway",
            "name": "Unexpected Network Gateway Indicator",
            "description": "Detects gateway-like behavior (ARP replies/RA/DHCP options context) from unexpected sources.",
            "enabled": True,
            "protocol": "any",
            "severity": "high",
            "confidence": "low",
            "threshold": 1,
            "window_seconds": 300,
            "approved_ips": [],
            "alert_cooldown_seconds": 120,
            "category": "rogue-service",
            "remediation": "Validate the gateway source against approved network design. Investigate ARP spoofing or rogue gateway indicators with corroborating evidence.",
            "false_positive_guidance": "Legitimate gateway failover or proxy ARP can appear similar.",
        },
    ]
    return [RuleDefinition.model_validate(d) for d in defs]


def merge_rules(defaults: list[RuleDefinition], overrides: list[RuleDefinition]) -> list[RuleDefinition]:
    """Merge override rules into defaults by rule id."""
    by_id: dict[str, RuleDefinition] = {r.id: r for r in defaults}
    for rule in overrides:
        by_id[rule.id] = rule
    return list(by_id.values())
