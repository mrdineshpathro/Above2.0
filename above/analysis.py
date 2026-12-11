"""Passive, streaming network inventory and evidence-based observations.

This module preserves the v2 public API (Analyzer, write_report) while using
the richer v3 processing/detection engine internally.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import csv
import json
from typing import Any, Optional

from scapy.all import ARP, BOOTP, DHCP, Dot1Q, Ether, IP, IPv6, TCP, UDP
from scapy.layers.inet6 import ICMPv6ND_RA
from scapy.contrib.lldp import LLDPDU, LLDPDUSystemName
from scapy.contrib.cdp import CDPv2_HDR, CDPMsgDeviceID

from above.above_oui_dict import above_oui
from above.core.processor import PacketProcessor
from above.detection.engine import DetectionEngine
from above.detection.rules import get_default_rule_definitions
from above.inventory.devices import DeviceInventory
from above.inventory.vendors import VendorLookup


def timestamp(packet: Any) -> str:
    return datetime.fromtimestamp(float(packet.time), timezone.utc).isoformat()


def _normalize_mac(mac: str) -> str:
    return mac.replace(":", "").replace("-", "").upper()[:6]


class Analyzer:
    """Backward-compatible passive analyzer.

    Preserves the v2 interface used by tests and legacy CLI.
    """

    def __init__(
        self,
        protocols: Optional[list[str]] = None,
        address: Optional[str] = None,
        vlan: Optional[int] = None,
        severity: Optional[str] = None,
        allowlist: Optional[list[str]] = None,
    ) -> None:
        self.protocols = {x.upper() for x in protocols or []}
        self.address = address.lower() if address else None
        self.vlan = vlan
        self.severity = severity
        self.allowlist = set((allowlist or []))
        self.allowlist_lower = {x.lower() for x in self.allowlist}
        self.devices: dict[str, dict[str, Any]] = {}
        self.counts: Counter[str] = Counter()
        self.vlans: Counter[str] = Counter()
        self.findings: dict[tuple[str, str], dict[str, Any]] = {}
        self.total = 0
        self.first_seen: Optional[str] = None
        self.last_seen: Optional[str] = None

        # v3 internals for richer detection while keeping v2 output shape.
        self._processor = PacketProcessor()
        self._vendor = VendorLookup()
        self._inventory = DeviceInventory()
        self._detection = DetectionEngine(
            get_default_rule_definitions(),
            trusted={"macs": [], "ips": [], "dhcp_servers": [], "gateways": [], "ipv6_routers": []},
        )

    def observe(self, packet: Any) -> None:
        try:
            self._observe(packet)
        except (AttributeError, IndexError, TypeError, ValueError, OverflowError):
            # A damaged frame must not stop analysis of the remaining capture.
            self.counts["MALFORMED"] += 1

    def _matches_filters(self, p: Any) -> bool:
        names: set[str] = set()
        for name, layer in [
            ("ARP", ARP),
            ("DHCP", DHCP),
            ("IPv4", IP),
            ("IPV6", IPv6),
            ("IPv6", IPv6),
            ("TCP", TCP),
            ("UDP", UDP),
            ("LLDP", LLDPDU),
            ("CDP", CDPv2_HDR),
        ]:
            if p.haslayer(layer):
                names.add(name.upper())
        if p.haslayer(Dot1Q):
            names.add("VLAN")
        if self.protocols and not names.intersection(self.protocols):
            return False

        ips: list[str] = []
        if p.haslayer(IP):
            ips.extend([str(p[IP].src), str(p[IP].dst)])
        if p.haslayer(IPv6):
            ips.extend([str(p[IPv6].src), str(p[IPv6].dst)])
        if p.haslayer(ARP):
            ips.extend([str(p[ARP].psrc), str(p[ARP].pdst)])
        macs = [str(p[Ether].src), str(p[Ether].dst)] if p.haslayer(Ether) else []
        if self.address and self.address not in [str(x).lower() for x in ips + macs]:
            return False
        if self.vlan is not None and (not p.haslayer(Dot1Q) or int(p[Dot1Q].vlan) != int(self.vlan)):
            return False
        return True

    def _observe(self, p: Any) -> None:
        if not self._matches_filters(p):
            return

        when = timestamp(p)
        self.total += 1
        self.first_seen = min(self.first_seen, when) if self.first_seen else when
        self.last_seen = max(self.last_seen, when) if self.last_seen else when

        # Protocol counts (v2 behavior).
        names: set[str] = set()
        for name, layer in [
            ("ARP", ARP),
            ("DHCP", DHCP),
            ("IPv4", IP),
            ("IPv6", IPv6),
            ("TCP", TCP),
            ("UDP", UDP),
            ("LLDP", LLDPDU),
            ("CDP", CDPv2_HDR),
        ]:
            if p.haslayer(layer):
                names.add(name.upper())
        if p.haslayer(Dot1Q):
            names.add("VLAN")
        self.counts.update(names or ["OTHER"])

        if p.haslayer(Dot1Q):
            self.vlans[str(p[Dot1Q].vlan)] += 1

        mac = p[Ether].src.lower() if p.haslayer(Ether) else None
        src_ip = p[IP].src if p.haslayer(IP) else p[IPv6].src if p.haslayer(IPv6) else None
        if p.haslayer(ARP):
            mac, src_ip = str(p[ARP].hwsrc).lower(), str(p[ARP].psrc)

        if mac and mac != "00:00:00:00:00:00":
            device = self.devices.setdefault(
                mac,
                {
                    "mac": mac,
                    "vendor": self._vendor.lookup(mac),
                    "ips": [],
                    "names": [],
                    "first_seen": when,
                    "last_seen": when,
                    "packets": 0,
                },
            )
            device["first_seen"] = min(device["first_seen"], when)
            device["last_seen"] = max(device["last_seen"], when)
            device["packets"] += 1
            if device.get("vendor") in (None, "", "Unknown"):
                device["vendor"] = self._vendor.lookup(mac)
            for layer, field in [(LLDPDUSystemName, "system_name"), (CDPMsgDeviceID, "val")]:
                if p.haslayer(layer):
                    raw = getattr(p[layer], field, b"")
                    name = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
                    if name and name not in device["names"]:
                        device["names"].append(name)
            if src_ip and src_ip not in ("0.0.0.0", "::") and src_ip not in device["ips"]:
                device["ips"].append(src_ip)

        # Use v3 detection engine for findings (richer, segment-aware), but adapt to v2 shape.
        meta = self._processor.process(p)
        if meta is not None:
            for finding in self._detection.evaluate(meta):
                self._ingest_finding(finding, when, subject_mac=mac, subject_ip=src_ip)

    def _ingest_finding(self, finding: Any, when: str, *, subject_mac: Optional[str], subject_ip: Optional[str]) -> None:
        # Allowlist suppression (v2 semantics): suppress when subject IP/MAC matches.
        subjects = {str(subject_mac or "").lower(), str(subject_ip or "").lower()}
        if any(s in self.allowlist_lower for s in subjects if s):
            return
        # Also suppress if evidence references allowlisted values.
        if any(str(v).lower() in self.allowlist_lower for v in (finding.source_ips + finding.source_macs)):
            return
        if self.severity and finding.severity != self.severity:
            return

        key = (finding.rule_id, finding.title)
        if key not in self.findings:
            self.findings[key] = {
                "rule": finding.rule_id,
                "severity": finding.severity,
                "title": finding.title,
                "evidence": finding.evidence if isinstance(finding.evidence, str) else self._evidence_summary(finding),
                "first_seen": finding.first_seen,
                "last_seen": finding.last_seen,
                "occurrences": finding.occurrences,
                "confidence": finding.confidence,
                "mitigation": finding.recommended_action,
                # v3 additive fields
                "id": finding.id,
                "description": finding.description,
                "affected_segment": finding.affected_segment,
                "false_positive_note": finding.false_positive_note,
                "source_ips": finding.source_ips,
                "source_macs": finding.source_macs,
            }
        else:
            item = self.findings[key]
            item["last_seen"] = finding.last_seen
            item["first_seen"] = min(item["first_seen"], finding.first_seen)
            item["occurrences"] = finding.occurrences
            item["evidence"] = finding.evidence if isinstance(finding.evidence, str) else self._evidence_summary(finding)
            item["confidence"] = finding.confidence
            item["mitigation"] = finding.recommended_action
            item["source_ips"] = finding.source_ips
            item["source_macs"] = finding.source_macs

    @staticmethod
    def _evidence_summary(finding: Any) -> str:
        ev = finding.evidence or {}
        if not isinstance(ev, dict):
            return str(ev)
        # Produce a compact human-readable summary.
        parts = []
        for key in ("ip", "server_ip", "router_ip", "mac_addresses", "server_ips", "router_ips", "gateway_ip", "previous_root", "current_root", "snmp_version", "cdp_device_id", "lldp_system_name"):
            if key in ev and ev[key] not in (None, "", []):
                val = ev[key]
                if isinstance(val, list):
                    val = ", ".join(str(x) for x in val[:6])
                parts.append(f"{key}={val}")
        return "; ".join(parts) if parts else json.dumps(ev, sort_keys=True)[:500]

    def find(self, rule: str, severity: str, title: str, evidence: str, when: str, mitigation: str, subject: str) -> None:
        """Backward-compatible manual finding injection (used by legacy code paths)."""
        if subject.lower() in self.allowlist_lower or (self.severity and severity != self.severity):
            return
        key = (rule, title)
        if key not in self.findings:
            self.findings[key] = {
                "rule": rule,
                "severity": severity,
                "title": title,
                "evidence": evidence,
                "first_seen": when,
                "last_seen": when,
                "occurrences": 1,
                "confidence": "observation",
                "mitigation": mitigation,
            }
        else:
            item = self.findings[key]
            item["last_seen"] = max(item["last_seen"], when)
            item["first_seen"] = min(item["first_seen"], when)
            item["occurrences"] += 1
            item["evidence"] = evidence

    def report(self) -> dict[str, Any]:
        devices = sorted(self.devices.values(), key=lambda d: d["mac"])
        # Ensure backward-compat fields exist.
        for d in devices:
            d.setdefault("ips", [])
            d.setdefault("names", [])
            d.setdefault("packets", 0)
        return {
            "schema_version": 1,
            "packets": self.total,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "protocols": dict(sorted(self.counts.items())),
            "vlans": dict(sorted(self.vlans.items())),
            "devices": devices,
            "findings": list(self.findings.values()),
        }


def write_report(report: dict[str, Any], path: str, fmt: str) -> None:
    if fmt == "json":
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
    else:
        # One row per device; findings and summary are available in JSON.
        with open(path, "w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=["mac", "vendor", "ips", "names", "first_seen", "last_seen", "packets"],
            )
            writer.writeheader()
            for device in report.get("devices", []):
                row = {**device}
                row["ips"] = ";".join(device.get("ips", []))
                row["names"] = ";".join(device.get("names", []))
                # Backward compat: v3 devices may use packet_count.
                if "packets" not in row and "packet_count" in row:
                    row["packets"] = row["packet_count"]
                writer.writerow({k: row.get(k, "") for k in writer.fieldnames})


def write_jsonl(report: dict[str, Any], path: str) -> None:
    """Export report as JSON Lines (one event per line)."""
    with open(path, "w", encoding="utf-8") as f:
        # Session summary line
        f.write(json.dumps({"type": "session", **{k: v for k, v in report.items() if k not in {"devices", "findings"}}}, ensure_ascii=False) + "\n")
        for device in report.get("devices", []):
            f.write(json.dumps({"type": "device", **device}, ensure_ascii=False) + "\n")
        for finding in report.get("findings", []):
            f.write(json.dumps({"type": "finding", **finding}, ensure_ascii=False) + "\n")
