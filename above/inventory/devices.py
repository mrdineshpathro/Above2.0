"""Device inventory and evidence-based classification."""

from __future__ import annotations

from collections import Counter
from typing import Any, Optional

from above.core.events import DeviceRecord, PacketMeta
from above.core.logger import get_logger

logger = get_logger("inventory.devices")


def _is_real_mac(mac: Optional[str]) -> bool:
    if not mac:
        return False
    m = mac.lower()
    return m not in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}


def _is_real_ip(ip: Optional[str]) -> bool:
    if not ip:
        return False
    return ip not in {"0.0.0.0", "::", "255.255.255.255"}  # nosec B104 - IP comparison, not socket bind


def classify_device(protocols: set[str], info_samples: list[dict[str, Any]]) -> tuple[str, str, list[str]]:
    """Evidence-based device type classification.

    Returns (device_type, confidence, reasons).
    This is intentionally conservative: it only classifies when evidence is strong.
    """
    reasons: list[str] = []
    scores: Counter[str] = Counter()

    # Infrastructure hints
    if "CDP" in protocols or "LLDP" in protocols:
        scores["network-infrastructure"] += 3
        reasons.append("discovery-protocol:cdp/lldp")
    if "STP" in protocols:
        scores["switch"] += 3
        reasons.append("stp-observed")
    if "OSPF" in protocols or "BGP" in protocols or "EIGRP" in protocols:
        scores["router"] += 3
        reasons.append("routing-protocol")
    if "HSRP" in protocols or "VRRP" in protocols or "GLBP" in protocols:
        scores["router"] += 2
        reasons.append("gateway-redundancy-protocol")
    if "SNMP" in protocols:
        scores["managed-network-device"] += 1
        reasons.append("snmp-observed")
    if "Modbus" in protocols or "S7COMM" in protocols or "OMRON" in protocols:
        scores["ot-ics-device"] += 4
        reasons.append("industrial-protocol")
    if "EAPOL" in protocols:
        scores["supplicant-or-authenticator"] += 1
        reasons.append("eapol-observed")
    if "DHCP" in protocols:
        # Could be server or client; look at info.
        for info in info_samples:
            name = info.get("dhcp_message_name")
            if name in {"offer", "ack", "nak"} or info.get("bootp_op") == 2:
                scores["dhcp-server"] += 2
                reasons.append("dhcp-server-response")
                break
    if "ICMPv6" in protocols:
        for info in info_samples:
            if info.get("icmpv6_ra"):
                scores["router"] += 2
                reasons.append("ipv6-router-advertisement")
                break
    if "mDNS" in protocols or "SSDP" in protocols:
        scores["endpoint"] += 1
        reasons.append("service-discovery-endpoint")

    if not scores:
        return "unknown", "low", []

    device_type, score = scores.most_common(1)[0]
    if score >= 4:
        confidence = "high"
    elif score >= 2:
        confidence = "medium"
    else:
        confidence = "low"
    # Deduplicate reasons preserving order.
    seen = set()
    uniq_reasons = []
    for r in reasons:
        if r not in seen:
            uniq_reasons.append(r)
            seen.add(r)
    return device_type, confidence, uniq_reasons


class DeviceInventory:
    """In-memory device inventory built from observed packet metadata."""

    def __init__(self) -> None:
        self._devices: dict[str, dict[str, Any]] = {}

    def observe(self, meta: PacketMeta) -> Optional[DeviceRecord]:
        mac = (meta.src_mac or "").lower()
        if not _is_real_mac(mac):
            return None
        rec = self._devices.get(mac)
        if rec is None:
            rec = {
                "mac": mac,
                "vendor": "Unknown",
                "ips": set(),
                "ipv6_addresses": set(),
                "hostnames": set(),
                "protocols": Counter(),
                "vlans": set(),
                "first_seen": meta.ts.isoformat(),
                "last_seen": meta.ts.isoformat(),
                "packet_count": 0,
                "bytes_seen": 0,
                "info_samples": [],
                "is_trusted": False,
                "notes": "",
                "tags": set(),
                "risk_score": 0,
                "risk_reasons": [],
            }
            self._devices[mac] = rec

        rec["last_seen"] = meta.ts.isoformat()
        if meta.ts.isoformat() < rec["first_seen"]:
            rec["first_seen"] = meta.ts.isoformat()
        rec["packet_count"] += 1
        rec["bytes_seen"] += max(0, int(meta.length or 0))

        if _is_real_ip(meta.src_ip):
            ip = str(meta.src_ip)
            if ":" in ip:
                rec["ipv6_addresses"].add(ip)
            else:
                rec["ips"].add(ip)

        for proto in meta.protocols:
            rec["protocols"][proto] += 1
        if meta.vlan_id is not None:
            rec["vlans"].add(meta.vlan_id)

        # Hostname hints (sanitized by processor).
        hostname = meta.info.get("dhcp_hostname") or meta.info.get("lldp_system_name") or meta.info.get("cdp_device_id")
        if hostname:
            hn = str(hostname).strip()[:128]
            if hn:
                rec["hostnames"].add(hn)

        # Keep a few info samples for classification.
        if len(rec["info_samples"]) < 10:
            rec["info_samples"].append(meta.info)

        return self._to_record(rec)

    def set_vendor(self, mac: str, vendor: str) -> None:
        rec = self._devices.get(mac.lower())
        if rec:
            rec["vendor"] = vendor

    def mark_trusted(self, mac: str, trusted: bool = True) -> None:
        rec = self._devices.get(mac.lower())
        if rec:
            rec["is_trusted"] = trusted

    def set_notes(self, mac: str, notes: str) -> None:
        rec = self._devices.get(mac.lower())
        if rec:
            rec["notes"] = notes[:2000]

    def get(self, mac: str) -> Optional[DeviceRecord]:
        rec = self._devices.get(mac.lower())
        return self._to_record(rec) if rec else None

    def all(self) -> list[DeviceRecord]:
        return [self._to_record(r) for r in self._devices.values()]

    def count(self) -> int:
        return len(self._devices)

    def _to_record(self, rec: dict[str, Any]) -> DeviceRecord:
        protocols = set(rec["protocols"].keys())
        device_type, confidence, reasons = classify_device(protocols, rec.get("info_samples", []))
        # Risk scoring (explainable). Simple additive model.
        risk = 0
        risk_reasons: list[str] = []
        if not rec["is_trusted"]:
            risk += 5
            risk_reasons.append("not-in-trusted-inventory")
        if "Modbus" in protocols or "S7COMM" in protocols or "OMRON" in protocols:
            risk += 15
            risk_reasons.append("industrial-protocol-observed")
        if "SNMP" in protocols:
            risk += 10
            risk_reasons.append("snmp-observed")
        if "Telnet" in protocols:  # unlikely as protocol label but safe
            risk += 20
            risk_reasons.append("cleartext-management")
        if "CDP" in protocols or "LLDP" in protocols:
            risk += 5
            risk_reasons.append("infrastructure-metadata-exposure")
        if device_type in {"router", "switch", "network-infrastructure"}:
            risk += 5
            risk_reasons.append("infrastructure-device")
        risk = min(100, risk)
        return DeviceRecord(
            mac=rec["mac"],
            vendor=rec.get("vendor") or "Unknown",
            ips=sorted(rec["ips"]),
            ipv6_addresses=sorted(rec["ipv6_addresses"]),
            hostnames=sorted(rec["hostnames"]),
            device_type=device_type,
            device_type_confidence=confidence,  # type: ignore[arg-type]
            protocols=sorted(protocols),
            vlans=sorted(rec["vlans"]),
            first_seen=rec["first_seen"],
            last_seen=rec["last_seen"],
            packet_count=rec["packet_count"],
            bytes_seen=rec["bytes_seen"],
            is_trusted=bool(rec["is_trusted"]),
            risk_score=risk,
            risk_reasons=risk_reasons or reasons,
            notes=rec.get("notes", ""),
            tags=sorted(rec.get("tags", set())),
        )


def compute_risk_score(device: DeviceRecord, findings_for_device: list[Any]) -> tuple[int, list[str]]:
    """Compute an explainable risk score (0-100) for a device."""
    score = 0
    reasons: list[str] = []
    if not device.is_trusted:
        score += 10
        reasons.append("device-not-trusted")
    for finding in findings_for_device:
        sev = getattr(finding, "severity", "low")
        if sev == "critical":
            score += 30
            reasons.append("critical-finding")
        elif sev == "high":
            score += 20
            reasons.append("high-finding")
        elif sev == "medium":
            score += 10
            reasons.append("medium-finding")
        else:
            score += 3
            reasons.append("low-finding")
    if device.device_type in {"router", "switch", "network-infrastructure", "dhcp-server"}:
        score += 5
        reasons.append("infrastructure-role")
    # Cap and dedupe reasons
    score = max(0, min(100, score))
    deduped: list[str] = []
    seen = set()
    for r in reasons:
        if r not in seen:
            deduped.append(r)
            seen.add(r)
    return score, deduped[:10]
