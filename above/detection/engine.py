"""Defensive detection engine for ABOVE 3.0.

The engine evaluates sanitized packet metadata against configured rules.
It is stateful within a session and produces reproducible findings.

Design constraints:
- Passive observation only.
- No credential extraction.
- No payload inspection.
- Explainable, deterministic logic.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Optional

from above.core.events import Finding, PacketMeta
from above.core.logger import get_logger
from above.detection.rules import RuleDefinition, get_default_rule_definitions, merge_rules
from above.detection.severity import normalize_confidence, normalize_severity

logger = get_logger("detection.engine")


def _ts(meta: PacketMeta) -> str:
    return meta.ts.isoformat()


def _segment_key(meta: PacketMeta) -> str:
    # VLAN is the primary segment context; fall back to "global".
    if meta.vlan_id is not None:
        return f"vlan:{meta.vlan_id}"
    return "global"


def _ip_is_global(ip: Optional[str]) -> bool:
    if not ip:
        return False
    return ip not in {"0.0.0.0", "::", "255.255.255.255"}  # nosec B104 - IP comparison, not socket bind


def _mac_is_real(mac: Optional[str]) -> bool:
    if not mac:
        return False
    return mac.lower() not in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}


@dataclass
class _FindingState:
    finding: Finding
    last_emitted_at: float = 0.0


class DetectionEngine:
    """Stateful detection engine.

    Parameters
    ----------
    rules:
        Rule definitions. If None, built-in defaults are used.
    trusted:
        Trusted entity configuration (dict-like with macs/ips/dhcp_servers/dns_servers/gateways/ipv6_routers).
    """

    def __init__(
        self,
        rules: list[RuleDefinition] | None = None,
        *,
        trusted: dict[str, Any] | None = None,
        expected_vlans: list[int] | None = None,
    ) -> None:
        defaults = get_default_rule_definitions()
        self.rules: dict[str, RuleDefinition] = {r.id: r for r in (rules or defaults)}
        # If caller passed partial rules, merge with defaults so core detectors remain configured.
        if rules is not None:
            merged = merge_rules(defaults, rules)
            self.rules = {r.id: r for r in merged}

        trusted = trusted or {}
        self.trusted_macs = {str(x).lower() for x in trusted.get("macs", [])}
        self.trusted_ips = {str(x) for x in trusted.get("ips", [])}
        self.trusted_dhcp_servers = {str(x) for x in trusted.get("dhcp_servers", [])}
        self.trusted_dns_servers = {str(x) for x in trusted.get("dns_servers", [])}
        self.trusted_gateways = {str(x) for x in trusted.get("gateways", [])}
        self.trusted_ipv6_routers = {str(x) for x in trusted.get("ipv6_routers", [])}
        self.expected_vlans = set(expected_vlans or [])

        # State
        self._findings: dict[tuple[str, str], _FindingState] = {}
        self._arp_ip_to_macs: dict[tuple[str, str], set[str]] = defaultdict(set)  # (segment, ip) -> macs
        self._arp_conflict_counts: dict[tuple[str, str], int] = defaultdict(int)
        self._dhcp_servers: dict[str, set[str]] = defaultdict(set)  # segment -> server IPs
        self._ipv6_routers: dict[str, set[str]] = defaultdict(set)  # segment -> router IPs
        self._stp_roots: dict[str, str] = {}  # segment -> root id/mac
        self._stp_root_changes: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=200))
        self._dns_queries: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=2000))  # src_ip -> timestamps
        self._dns_suspicious: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=500))
        self._packet_rate: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=10000))  # src key -> timestamps
        self._protocol_rate: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=10000))
        self._seen_devices: set[str] = set()
        self._known_vlans: set[int] = set()
        self._gateway_arp_observations: dict[tuple[str, str], set[str]] = defaultdict(set)  # (segment, ip) -> macs
        self._total_packets: int = 0
        self._rate_windows: list[tuple[float, int]] = []  # (epoch, packet_count) for statistical anomaly

    @property
    def findings(self) -> list[Finding]:
        return [state.finding for state in self._findings.values()]

    def get_rule(self, rule_id: str) -> Optional[RuleDefinition]:
        return self.rules.get(rule_id)

    def is_enabled(self, rule_id: str) -> bool:
        rule = self.rules.get(rule_id)
        return bool(rule and rule.enabled)

    def evaluate(self, meta: PacketMeta) -> list[Finding]:
        """Evaluate a packet's metadata and return any findings emitted/updated."""
        self._total_packets += 1
        emitted: list[Finding] = []

        handlers = [
            self._check_arp,
            self._check_dhcp,
            self._check_dns,
            self._check_flood,
            self._check_ipv6_ra,
            self._check_unknown_device,
            self._check_vlan,
            self._check_unencrypted_protocols,
            self._check_cdp_lldp,
            self._check_stp,
            self._check_redundancy,
            self._check_ospf,
            self._check_bgp,
            self._check_snmp,
            self._check_modbus,
            self._check_unexpected_gateway,
        ]
        for handler in handlers:
            try:
                result = handler(meta)
                if result:
                    emitted.extend(result)
            except Exception:
                logger.exception("Detection handler failed: %s", handler.__name__)

        # Statistical traffic anomaly (simple rate baseline) evaluated periodically.
        try:
            anomaly = self._check_statistical_anomaly(meta)
            if anomaly:
                emitted.extend(anomaly)
        except Exception:
            logger.exception("Statistical anomaly check failed")

        return emitted

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _make_finding(
        self,
        *,
        rule_id: str,
        title: str,
        description: str,
        meta: PacketMeta,
        evidence: dict[str, Any],
        source_ips: list[str] | None = None,
        source_macs: list[str] | None = None,
        severity_override: str | None = None,
        confidence_override: str | None = None,
        dedupe_key: str | None = None,
        affected_segment: str | None = None,
    ) -> Optional[Finding]:
        rule = self.rules.get(rule_id)
        if not rule or not rule.enabled:
            return None

        key = (rule_id, dedupe_key or title)
        ts = _ts(meta)
        segment = affected_segment or _segment_key(meta)
        ips = sorted({ip for ip in (source_ips or []) if ip})
        macs = sorted({m.lower() for m in (source_macs or []) if m})

        # Apply rule-level approved/trusted suppressions.
        if ips and rule.approved_ips and all(ip in set(rule.approved_ips) for ip in ips):
            return None
        if macs and rule.approved_macs and all(m in {x.lower() for x in rule.approved_macs} for m in macs):
            return None
        # Global trusted suppression (MAC/IP).
        if macs and all(m in self.trusted_macs for m in macs):
            # Still allow some hygiene observations; but generally suppress.
            # We keep unknown-device suppression via trusted_macs in its handler.
            pass

        evidence = dict(evidence)
        evidence.setdefault("observation_time", ts)
        evidence.setdefault("segment", segment)
        # Keep evidence bounded.
        if len(evidence) > 50:
            evidence = dict(list(evidence.items())[:50])

        state = self._findings.get(key)
        if state is None:
            finding = Finding(
                rule_id=rule.id,
                title=title,
                description=description or rule.description,
                severity=normalize_severity(severity_override or rule.severity),
                confidence=normalize_confidence(confidence_override or rule.confidence),
                category=rule.category,
                protocol=rule.protocol,
                first_seen=ts,
                last_seen=ts,
                occurrences=1,
                evidence=evidence,
                affected_segment=segment,
                recommended_action=rule.remediation,
                false_positive_note=rule.false_positive_guidance,
                source_ips=ips,
                source_macs=macs,
            )
            self._findings[key] = _FindingState(finding=finding, last_emitted_at=meta.ts.timestamp())
            return finding

        # Update existing finding.
        finding = state.finding
        finding.last_seen = ts
        if ts < finding.first_seen:
            finding.first_seen = ts
        finding.occurrences += 1
        finding.evidence = evidence
        finding.affected_segment = segment
        for ip in ips:
            if ip not in finding.source_ips:
                finding.source_ips.append(ip)
        for mac in macs:
            if mac not in finding.source_macs:
                finding.source_macs.append(mac)
        # Escalate severity if override is higher.
        if severity_override:
            from above.detection.severity import SEVERITY_ORDER
            if SEVERITY_ORDER.get(normalize_severity(severity_override), 0) > SEVERITY_ORDER.get(finding.severity, 0):
                finding.severity = normalize_severity(severity_override)
        return finding

    # ------------------------------------------------------------------
    # Rule handlers
    # ------------------------------------------------------------------

    def _check_arp(self, meta: PacketMeta) -> list[Finding]:
        if "ARP" not in meta.protocols:
            return []
        out: list[Finding] = []
        ip = meta.src_ip
        mac = (meta.src_mac or "").lower()
        if not _ip_is_global(ip) or not _mac_is_real(mac):
            return []
        segment = _segment_key(meta)
        key = (segment, ip)  # type: ignore[arg-type]
        macs = self._arp_ip_to_macs[key]
        macs.add(mac)
        if len(macs) > 1:
            conflict_macs = sorted(macs)
            self._arp_conflict_counts[key] += 1
            finding = self._make_finding(
                rule_id="arp-conflict",
                title=f"Multiple MAC addresses observed claiming IPv4 {ip}",
                description=(
                    f"Observed {len(conflict_macs)} different MAC addresses claiming {ip} in {segment}. "
                    "This can indicate duplicate IP assignment, ARP spoofing, or a legitimate failover."
                ),
                meta=meta,
                evidence={
                    "ip": ip,
                    "mac_addresses": conflict_macs,
                    "segment": segment,
                    "observation": "arp-conflict",
                },
                source_ips=[ip],  # type: ignore[list-item]
                source_macs=conflict_macs,
                dedupe_key=f"{segment}:{ip}",
                affected_segment=segment,
            )
            if finding:
                out.append(finding)

            # Duplicate IP (higher severity) when repeated conflicts seen.
            dup_rule = self.rules.get("duplicate-ip")
            threshold = dup_rule.threshold if dup_rule else 2
            if self._arp_conflict_counts[key] >= threshold:
                dup = self._make_finding(
                    rule_id="duplicate-ip",
                    title=f"Repeated duplicate IP indicator for {ip}",
                    description=(
                        f"Repeated ARP conflicts observed for {ip} in {segment}. "
                        "This strengthens evidence of duplicate addressing or active ARP conflict."
                    ),
                    meta=meta,
                    evidence={
                        "ip": ip,
                        "mac_addresses": conflict_macs,
                        "segment": segment,
                        "conflict_observations": self._arp_conflict_counts[key],
                    },
                    source_ips=[ip],  # type: ignore[list-item]
                    source_macs=conflict_macs,
                    dedupe_key=f"{segment}:{ip}:duplicate",
                    affected_segment=segment,
                )
                if dup:
                    out.append(dup)
        return out

    def _check_dhcp(self, meta: PacketMeta) -> list[Finding]:
        if "DHCP" not in meta.protocols:
            return []
        out: list[Finding] = []
        msg_name = meta.info.get("dhcp_message_name")
        bootp_op = meta.info.get("bootp_op")
        # DHCP server responses: OFFER/ACK/NAK (message type 2/5/6) or BOOTP reply op=2.
        is_server_response = msg_name in {"offer", "ack", "nak"} or bootp_op == 2
        if not is_server_response:
            return []
        src_ip = meta.src_ip
        src_mac = (meta.src_mac or "").lower()
        if not _ip_is_global(src_ip):
            return []
        segment = _segment_key(meta)
        self._dhcp_servers[segment].add(src_ip)  # type: ignore[arg-type]
        servers = sorted(self._dhcp_servers[segment])

        # Unauthorized DHCP server.
        approved = set(self.trusted_dhcp_servers)
        rule = self.rules.get("unauthorized-dhcp-server")
        if rule:
            approved.update(rule.approved_ips)
            approved.update(rule.approved_devices)
        if approved and src_ip not in approved:
            finding = self._make_finding(
                rule_id="unauthorized-dhcp-server",
                title=f"DHCP server response from unapproved source {src_ip}",
                description=(
                    f"Observed DHCP {msg_name or 'response'} from {src_ip} in {segment}, which is not in the trusted DHCP baseline."
                ),
                meta=meta,
                evidence={
                    "server_ip": src_ip,
                    "server_mac": src_mac or None,
                    "message_type": msg_name,
                    "segment": segment,
                    "approved_dhcp_servers": sorted(approved),
                },
                source_ips=[src_ip],  # type: ignore[list-item]
                source_macs=[src_mac] if _mac_is_real(src_mac) else [],
                dedupe_key=f"{segment}:{src_ip}:unauthorized-dhcp",
                affected_segment=segment,
            )
            if finding:
                out.append(finding)

        # Multiple DHCP servers observed (observation).
        if len(servers) > 1:
            # Confidence/severity depends on baseline knowledge.
            severity = "low" if not approved else "medium"
            finding = self._make_finding(
                rule_id="multiple-dhcp-servers",
                title=f"Multiple DHCP servers observed in {segment}",
                description=(
                    f"Observed {len(servers)} DHCP server sources in {segment}: {', '.join(servers)}. "
                    "This may be normal in redundant networks or indicate a rogue server."
                ),
                meta=meta,
                evidence={
                    "server_ips": servers,
                    "latest_server_ip": src_ip,
                    "latest_server_mac": src_mac or None,
                    "segment": segment,
                },
                source_ips=servers,
                source_macs=[src_mac] if _mac_is_real(src_mac) else [],
                severity_override=severity,
                dedupe_key=f"{segment}:multiple-dhcp",
                affected_segment=segment,
            )
            if finding:
                out.append(finding)
        return out

    def _check_dns(self, meta: PacketMeta) -> list[Finding]:
        if "DNS" not in meta.protocols:
            return []
        if meta.info.get("dns_qr"):
            return []  # responses not analyzed by this simple heuristic
        qname = str(meta.info.get("dns_qname") or "")
        if not qname:
            return []
        out: list[Finding] = []
        src = meta.src_ip or meta.src_mac or "unknown"
        now = meta.ts.timestamp()
        self._dns_queries[src].append(now)

        suspicious = False
        reasons: list[str] = []
        if len(qname) > 80:
            suspicious = True
            reasons.append("long_query_name")
        if meta.info.get("dns_has_long_label"):
            suspicious = True
            reasons.append("long_label")
        if meta.info.get("dns_has_high_entropy"):
            suspicious = True
            reasons.append("high_entropy")
        if meta.info.get("dns_label_count", 0) > 8:
            suspicious = True
            reasons.append("many_labels")

        if suspicious:
            self._dns_suspicious[src].append(now)
            rule = self.rules.get("dns-anomaly")
            threshold = rule.threshold if rule else 5
            window = rule.window_seconds if rule else 120
            recent = [t for t in self._dns_suspicious[src] if now - t <= window]
            if len(recent) >= threshold:
                finding = self._make_finding(
                    rule_id="dns-anomaly",
                    title=f"Suspicious DNS query pattern observed from {src}",
                    description=(
                        f"Observed {len(recent)} DNS queries with suspicious metadata characteristics from {src} "
                        f"within {window}s. Example query: {qname[:120]}"
                    ),
                    meta=meta,
                    evidence={
                        "source": src,
                        "recent_suspicious_count": len(recent),
                        "window_seconds": window,
                        "example_qname": qname[:120],
                        "qname_length": len(qname),
                        "reasons": reasons,
                    },
                    source_ips=[meta.src_ip] if meta.src_ip else [],
                    source_macs=[meta.src_mac] if _mac_is_real(meta.src_mac) else [],
                    dedupe_key=f"dns:{src}",
                )
                if finding:
                    out.append(finding)
        return out

    def _check_flood(self, meta: PacketMeta) -> list[Finding]:
        out: list[Finding] = []
        src = meta.src_ip or meta.src_mac or "unknown"
        now = meta.ts.timestamp()
        dq = self._packet_rate[src]
        dq.append(now)
        rule = self.rules.get("network-flood")
        if not rule or not rule.enabled:
            return []
        window = rule.window_seconds
        threshold = rule.threshold
        # Prune old timestamps (left side).
        while dq and now - dq[0] > window:
            dq.popleft()
        if len(dq) >= threshold:
            finding = self._make_finding(
                rule_id="network-flood",
                title=f"High packet rate observed from {src}",
                description=(
                    f"Observed {len(dq)} packets from {src} within {window}s (threshold {threshold}). "
                    "This is a traffic-volume indicator and requires context to assess impact."
                ),
                meta=meta,
                evidence={
                    "source": src,
                    "packet_count_in_window": len(dq),
                    "window_seconds": window,
                    "threshold": threshold,
                    "protocol": meta.protocol,
                },
                source_ips=[meta.src_ip] if meta.src_ip else [],
                source_macs=[meta.src_mac] if _mac_is_real(meta.src_mac) else [],
                dedupe_key=f"flood:{src}",
            )
            if finding:
                out.append(finding)
        return out

    def _check_ipv6_ra(self, meta: PacketMeta) -> list[Finding]:
        if not meta.info.get("icmpv6_ra"):
            return []
        src_ip = meta.src_ip
        src_mac = (meta.src_mac or "").lower()
        if not _ip_is_global(src_ip):
            return []
        out: list[Finding] = []
        segment = _segment_key(meta)
        self._ipv6_routers[segment].add(src_ip)  # type: ignore[arg-type]
        routers = sorted(self._ipv6_routers[segment])

        approved = set(self.trusted_ipv6_routers)
        rule = self.rules.get("unexpected-ipv6-router")
        if rule:
            approved.update(rule.approved_ips)
        if approved and src_ip not in approved:
            finding = self._make_finding(
                rule_id="unexpected-ipv6-router",
                title=f"Unexpected IPv6 router advertisement source {src_ip}",
                description=(
                    f"Observed IPv6 Router Advertisement from {src_ip} in {segment}, which is not in the trusted router baseline."
                ),
                meta=meta,
                evidence={
                    "router_ip": src_ip,
                    "router_mac": src_mac or None,
                    "segment": segment,
                    "approved_routers": sorted(approved),
                },
                source_ips=[src_ip],  # type: ignore[list-item]
                source_macs=[src_mac] if _mac_is_real(src_mac) else [],
                dedupe_key=f"{segment}:{src_ip}:unexpected-ra",
                affected_segment=segment,
            )
            if finding:
                out.append(finding)

        if len(routers) > 1:
            finding = self._make_finding(
                rule_id="multiple-ipv6-routers",
                title=f"Multiple IPv6 router advertisers observed in {segment}",
                description=(
                    f"Observed {len(routers)} IPv6 router advertisers in {segment}: {', '.join(routers)}. "
                    "This may be normal redundancy or an unauthorized router advertisement."
                ),
                meta=meta,
                evidence={
                    "router_ips": routers,
                    "latest_router_ip": src_ip,
                    "latest_router_mac": src_mac or None,
                    "segment": segment,
                },
                source_ips=routers,
                source_macs=[src_mac] if _mac_is_real(src_mac) else [],
                dedupe_key=f"{segment}:multiple-ra",
                affected_segment=segment,
            )
            if finding:
                out.append(finding)
        return out

    def _check_unknown_device(self, meta: PacketMeta) -> list[Finding]:
        mac = (meta.src_mac or "").lower()
        if not _mac_is_real(mac):
            return []
        if mac in self._seen_devices:
            return []
        self._seen_devices.add(mac)
        # Only alert if we have a trusted baseline (otherwise everything is "unknown").
        if not self.trusted_macs:
            return []
        if mac in self.trusted_macs:
            return []
        return [f for f in [
            self._make_finding(
                rule_id="unknown-device",
                title=f"Unknown device observed: {mac}",
                description=f"Observed a device ({mac}) not present in the trusted MAC baseline.",
                meta=meta,
                evidence={
                    "mac": mac,
                    "ip": meta.src_ip,
                    "protocol": meta.protocol,
                },
                source_ips=[meta.src_ip] if meta.src_ip else [],
                source_macs=[mac],
                dedupe_key=f"unknown-device:{mac}",
            )
        ] if f]

    def _check_vlan(self, meta: PacketMeta) -> list[Finding]:
        if meta.vlan_id is None:
            return []
        self._known_vlans.add(meta.vlan_id)
        if not self.expected_vlans:
            return []
        if meta.vlan_id in self.expected_vlans:
            return []
        return [f for f in [
            self._make_finding(
                rule_id="unexpected-vlan",
                title=f"Unexpected VLAN activity observed: VLAN {meta.vlan_id}",
                description=f"Observed VLAN {meta.vlan_id}, which is not in the expected VLAN set.",
                meta=meta,
                evidence={"vlan_id": meta.vlan_id, "expected_vlans": sorted(self.expected_vlans)},
                source_ips=[meta.src_ip] if meta.src_ip else [],
                source_macs=[meta.src_mac] if _mac_is_real(meta.src_mac) else [],
                dedupe_key=f"vlan:{meta.vlan_id}",
                affected_segment=f"vlan:{meta.vlan_id}",
            )
        ] if f]

    def _check_unencrypted_protocols(self, meta: PacketMeta) -> list[Finding]:
        """Warn on cleartext/legacy protocol observations (metadata only)."""
        out: list[Finding] = []
        proto = None
        detail = None
        severity = "low"
        # Telnet / FTP / HTTP / SNMP v1v2c / TFTP heuristics by port.
        dst = meta.dst_port
        src = meta.src_port
        ports = {p for p in (dst, src) if p is not None}
        if 23 in ports:
            proto, detail = "TELNET", "Telnet (cleartext remote management) observed"
        elif 21 in ports:
            proto, detail = "FTP", "FTP control traffic (cleartext credentials possible) observed"
        elif 80 in ports and "HTTP" not in meta.protocols:
            proto, detail = "HTTP", "HTTP cleartext traffic observed"
        elif 69 in ports:
            proto, detail = "TFTP", "TFTP (unauthenticated/cleartext file transfer) observed"
        elif "SNMP" in meta.protocols:
            ver = meta.info.get("snmp_version")
            if ver in {"v1", "v2c"}:
                # handled by snmp-insecure-version rule
                return []
            if ver == "unknown":
                proto, detail = "SNMP", "SNMP traffic observed (version not determined from metadata)"
        # Modbus is also cleartext but has its own rule.
        if not proto:
            return []

        finding = self._make_finding(
            rule_id="unencrypted-protocol",
            title=f"Unencrypted/legacy protocol observed: {proto}",
            description=detail or f"{proto} traffic observed.",
            meta=meta,
            evidence={
                "protocol": proto,
                "src_port": src,
                "dst_port": dst,
                "transport": "TCP" if "TCP" in meta.protocols else "UDP" if "UDP" in meta.protocols else None,
            },
            source_ips=[ip for ip in [meta.src_ip, meta.dst_ip] if ip],
            source_macs=[m for m in [meta.src_mac] if _mac_is_real(m)],
            severity_override=severity,
            dedupe_key=f"cleartext:{proto}:{_segment_key(meta)}",
        )
        if finding:
            out.append(finding)
        return out

    def _check_cdp_lldp(self, meta: PacketMeta) -> list[Finding]:
        out: list[Finding] = []
        if "CDP" in meta.protocols:
            finding = self._make_finding(
                rule_id="cdp-exposure",
                title="CDP infrastructure metadata exposure observed",
                description=(
                    "A CDP frame was observed. CDP can disclose device identity, platform, and management metadata to the local segment."
                ),
                meta=meta,
                evidence={
                    "cdp_device_id": meta.info.get("cdp_device_id"),
                    "cdp_port_id": meta.info.get("cdp_port_id"),
                    "cdp_platform": meta.info.get("cdp_platform"),
                    "cdp_ip": meta.info.get("cdp_ip"),
                    # Deliberately omit full software version from default evidence display? keep truncated.
                    "cdp_software_version": meta.info.get("cdp_software_version"),
                },
                source_ips=[meta.info["cdp_ip"]] if meta.info.get("cdp_ip") else ([meta.src_ip] if meta.src_ip else []),
                source_macs=[meta.src_mac] if _mac_is_real(meta.src_mac) else [],
                dedupe_key=f"cdp:{meta.src_mac or meta.info.get('cdp_device_id') or _segment_key(meta)}",
            )
            if finding:
                out.append(finding)
        if "LLDP" in meta.protocols:
            finding = self._make_finding(
                rule_id="lldp-exposure",
                title="LLDP infrastructure metadata exposure observed",
                description=(
                    "An LLDP frame was observed. LLDP can disclose system/port/management metadata to the local segment."
                ),
                meta=meta,
                evidence={
                    "lldp_system_name": meta.info.get("lldp_system_name"),
                    "lldp_system_description": meta.info.get("lldp_system_description"),
                    "lldp_port_id": meta.info.get("lldp_port_id"),
                    "lldp_mgmt_ip": meta.info.get("lldp_mgmt_ip"),
                },
                source_ips=[meta.info["lldp_mgmt_ip"]] if meta.info.get("lldp_mgmt_ip") else ([meta.src_ip] if meta.src_ip else []),
                source_macs=[meta.src_mac] if _mac_is_real(meta.src_mac) else [],
                dedupe_key=f"lldp:{meta.src_mac or meta.info.get('lldp_system_name') or _segment_key(meta)}",
            )
            if finding:
                out.append(finding)
        return out

    def _check_stp(self, meta: PacketMeta) -> list[Finding]:
        if "STP" not in meta.protocols:
            return []
        out: list[Finding] = []
        segment = _segment_key(meta)
        root_id = str(meta.info.get("stp_root_id") or meta.info.get("stp_root_mac") or "")
        bridge_id = str(meta.info.get("stp_bridge_id") or meta.info.get("stp_bridge_mac") or "")
        if not root_id and not bridge_id:
            return []
        prev = self._stp_roots.get(segment)
        current = root_id or bridge_id
        if prev is None:
            self._stp_roots[segment] = current
            return []
        if current != prev:
            now = meta.ts.timestamp()
            self._stp_roots[segment] = current
            self._stp_root_changes[segment].append(now)
            rule = self.rules.get("stp-topology-change")
            window = rule.window_seconds if rule else 120
            threshold = rule.threshold if rule else 2
            recent = [t for t in self._stp_root_changes[segment] if now - t <= window]
            if len(recent) >= threshold:
                finding = self._make_finding(
                    rule_id="stp-topology-change",
                    title=f"STP topology/root change observed in {segment}",
                    description=(
                        f"Observed STP root/bridge change in {segment}. Previous: {prev[:64]}, current: {current[:64]}. "
                        "This may indicate link changes, misconfiguration, or an unexpected spanning-tree participant."
                    ),
                    meta=meta,
                    evidence={
                        "previous_root": prev[:128],
                        "current_root": current[:128],
                        "recent_changes": len(recent),
                        "window_seconds": window,
                        "bridge_id": bridge_id[:128],
                    },
                    source_macs=[meta.src_mac] if _mac_is_real(meta.src_mac) else [],
                    dedupe_key=f"stp:{segment}",
                    affected_segment=segment,
                )
                if finding:
                    out.append(finding)
        return out

    def _check_redundancy(self, meta: PacketMeta) -> list[Finding]:
        out: list[Finding] = []
        if "HSRP" in meta.protocols:
            state = meta.info.get("hsrp_state")
            priority = meta.info.get("hsrp_priority")
            group = meta.info.get("hsrp_group")
            virtual_ip = meta.info.get("hsrp_virtual_ip")
            # Flag suspiciously low priority on active-ish announcements or general observation with context.
            evidence = {
                "hsrp_group": group,
                "hsrp_priority": priority,
                "hsrp_state": state,
                "hsrp_virtual_ip": virtual_ip,
                "hsrp_auth_present": meta.info.get("hsrp_auth_present", False),
            }
            # Heuristic: priority 0 or very unusual values are notable; also report observation for visibility.
            severity = "medium" if priority is not None and int(priority) < 50 else "low"
            finding = self._make_finding(
                rule_id="hsrp-observation",
                title=f"HSRP traffic observed (group {group}, priority {priority})",
                description=(
                    "HSRP redundancy traffic observed. Review group membership, priority, and authentication settings. "
                    "Unexpected participants can affect gateway availability."
                ),
                meta=meta,
                evidence=evidence,
                source_ips=[meta.src_ip] if meta.src_ip else [],
                source_macs=[meta.src_mac] if _mac_is_real(meta.src_mac) else [],
                severity_override=severity,
                dedupe_key=f"hsrp:{_segment_key(meta)}:{group}:{meta.src_ip or meta.src_mac}",
            )
            if finding:
                out.append(finding)

        if "VRRP" in meta.protocols:
            vrid = meta.info.get("vrrp_vrid")
            priority = meta.info.get("vrrp_priority")
            version = meta.info.get("vrrp_version")
            evidence = {
                "vrrp_vrid": vrid,
                "vrrp_priority": priority,
                "vrrp_version": version,
                "vrrp_virtual_ips": meta.info.get("vrrp_virtual_ips", []),
                "vrrp_auth_type": meta.info.get("vrrp_auth_type"),
            }
            severity = "medium" if priority is not None and int(priority) < 50 else "low"
            finding = self._make_finding(
                rule_id="vrrp-observation",
                title=f"VRRP traffic observed (VRID {vrid}, priority {priority})",
                description=(
                    "VRRP redundancy traffic observed. Verify authorized routers, priorities, and authentication settings."
                ),
                meta=meta,
                evidence=evidence,
                source_ips=[meta.src_ip] if meta.src_ip else [],
                source_macs=[meta.src_mac] if _mac_is_real(meta.src_mac) else [],
                severity_override=severity,
                dedupe_key=f"vrrp:{_segment_key(meta)}:{vrid}:{meta.src_ip or meta.src_mac}",
            )
            if finding:
                out.append(finding)
        return out

    def _check_ospf(self, meta: PacketMeta) -> list[Finding]:
        if "OSPF" not in meta.protocols:
            return []
        auth_type = meta.info.get("ospf_auth_type", 0)
        area = meta.info.get("ospf_area")
        severity = "medium"
        reasons = []
        if auth_type in (0, None):
            reasons.append("no_authentication")
            severity = "high"
        elif auth_type == 1:
            reasons.append("plaintext_authentication")
            severity = "high"
        finding = self._make_finding(
            rule_id="ospf-anomaly",
            title="OSPF routing traffic observed" + (" with weak/no authentication metadata" if reasons else ""),
            description=(
                "OSPF traffic observed. " + ("Metadata indicates weak or no authentication. " if reasons else "") +
                "Confirm neighbor/area configuration is authorized for this segment."
            ),
            meta=meta,
            evidence={
                "ospf_area": area,
                "ospf_router_id": meta.info.get("ospf_router_id"),
                "ospf_auth_type": auth_type,
                "reasons": reasons,
            },
            source_ips=[meta.src_ip] if meta.src_ip else [],
            source_macs=[meta.src_mac] if _mac_is_real(meta.src_mac) else [],
            severity_override=severity,
            dedupe_key=f"ospf:{_segment_key(meta)}:{meta.src_ip}:{area}:{auth_type}",
        )
        return [finding] if finding else []

    def _check_bgp(self, meta: PacketMeta) -> list[Finding]:
        if "BGP" not in meta.protocols:
            return []
        finding = self._make_finding(
            rule_id="bgp-event",
            title=f"BGP session traffic observed from {meta.src_ip or 'unknown source'}",
            description=(
                "BGP traffic observed. Validate peer identity, ASN, and session behavior against expected routing design."
            ),
            meta=meta,
            evidence={
                "bgp_peer_ip": meta.src_ip,
                "bgp_asn": meta.info.get("bgp_asn"),
                "bgp_hold_time": meta.info.get("bgp_hold_time"),
                "bgp_id": meta.info.get("bgp_id"),
            },
            source_ips=[meta.src_ip] if meta.src_ip else [],
            source_macs=[meta.src_mac] if _mac_is_real(meta.src_mac) else [],
            dedupe_key=f"bgp:{meta.src_ip}:{meta.info.get('bgp_asn')}",
        )
        return [finding] if finding else []

    def _check_snmp(self, meta: PacketMeta) -> list[Finding]:
        if "SNMP" not in meta.protocols:
            return []
        version = str(meta.info.get("snmp_version", "unknown"))
        if version not in {"v1", "v2c"}:
            return []
        finding = self._make_finding(
            rule_id="snmp-insecure-version",
            title=f"Insecure SNMP version observed ({version})",
            description=(
                f"SNMP {version} traffic observed. SNMPv1/v2c use cleartext community-string authentication. "
                "Credential values were not extracted."
            ),
            meta=meta,
            evidence={
                "snmp_version": version,
                "src_ip": meta.src_ip,
                "dst_ip": meta.dst_ip,
            },
            source_ips=[ip for ip in [meta.src_ip, meta.dst_ip] if ip],
            source_macs=[meta.src_mac] if _mac_is_real(meta.src_mac) else [],
            dedupe_key=f"snmp:{_segment_key(meta)}:{meta.src_ip}:{meta.dst_ip}:{version}",
        )
        return [finding] if finding else []

    def _check_modbus(self, meta: PacketMeta) -> list[Finding]:
        if "Modbus" not in meta.protocols:
            return []
        finding = self._make_finding(
            rule_id="modbus-activity",
            title="Modbus/TCP industrial protocol activity observed",
            description=(
                "Modbus/TCP traffic observed. Ensure this OT protocol is restricted to authorized segments and devices."
            ),
            meta=meta,
            evidence={
                "modbus_type": meta.info.get("modbus_type"),
                "modbus_unit_id": meta.info.get("modbus_unit_id"),
                "modbus_trans_id": meta.info.get("modbus_trans_id"),
                "src_ip": meta.src_ip,
                "dst_ip": meta.dst_ip,
                "dst_port": meta.dst_port,
            },
            source_ips=[ip for ip in [meta.src_ip, meta.dst_ip] if ip],
            source_macs=[meta.src_mac] if _mac_is_real(meta.src_mac) else [],
            dedupe_key=f"modbus:{_segment_key(meta)}:{meta.src_ip}:{meta.dst_ip}",
        )
        return [finding] if finding else []

    def _check_unexpected_gateway(self, meta: PacketMeta) -> list[Finding]:
        # Simple heuristic: ARP reply from an IP that looks like a gateway in local context but is not trusted.
        # We only trigger when a trusted gateway baseline is configured.
        if not self.trusted_gateways:
            return []
        if "ARP" not in meta.protocols:
            return []
        if meta.info.get("arp_op") != 2:
            return []
        src_ip = meta.src_ip
        src_mac = (meta.src_mac or "").lower()
        if not _ip_is_global(src_ip) or not _mac_is_real(src_mac):
            return []
        # If source IP is in trusted gateways, record its MAC; if MAC differs later, emit.
        if src_ip in self.trusted_gateways:
            segment = _segment_key(meta)
            key = (segment, src_ip)
            macs = self._gateway_arp_observations[key]
            macs.add(src_mac)
            if len(macs) > 1:
                return [f for f in [
                    self._make_finding(
                        rule_id="unexpected-gateway",
                        title=f"Gateway MAC change observed for {src_ip}",
                        description=(
                            f"Trusted gateway IP {src_ip} was observed with multiple MAC addresses in {segment}. "
                            "This may indicate failover or ARP spoofing."
                        ),
                        meta=meta,
                        evidence={
                            "gateway_ip": src_ip,
                            "mac_addresses": sorted(macs),
                            "segment": segment,
                        },
                        source_ips=[src_ip],
                        source_macs=sorted(macs),
                        dedupe_key=f"gateway:{segment}:{src_ip}",
                        affected_segment=segment,
                    )
                ] if f]
        return []

    def _check_statistical_anomaly(self, meta: PacketMeta) -> list[Finding]:
        # Simple moving-window packet rate anomaly.
        now = meta.ts.timestamp()
        # Bucket by second.
        if not self._rate_windows or int(now) != int(self._rate_windows[-1][0]):
            self._rate_windows.append((now, 1))
        else:
            last_t, last_c = self._rate_windows[-1]
            self._rate_windows[-1] = (last_t, last_c + 1)
        # Keep last 5 minutes.
        cutoff = now - 300
        self._rate_windows = [(t, c) for t, c in self._rate_windows if t >= cutoff]
        if len(self._rate_windows) < 30:
            return []
        counts = [c for _, c in self._rate_windows[:-1]]  # exclude current partial second
        if len(counts) < 20:
            return []
        mean = sum(counts) / len(counts)
        if mean <= 0:
            return []
        variance = sum((x - mean) ** 2 for x in counts) / len(counts)
        std = variance ** 0.5
        current = self._rate_windows[-1][1]
        # Trigger when current rate is a strong outlier.
        rule = self.rules.get("traffic-anomaly")
        if not rule or not rule.enabled:
            return []
        threshold_std = max(3.0, float(rule.threshold))
        if std == 0:
            return []
        if current <= mean + threshold_std * std:
            return []
        finding = self._make_finding(
            rule_id="traffic-anomaly",
            title="Traffic rate anomaly observed",
            description=(
                f"Current packets/sec ({current}) is above baseline mean ({mean:.1f}) + {threshold_std:.1f}*std ({std:.1f}). "
                "This is a statistical observation and may be benign."
            ),
            meta=meta,
            evidence={
                "current_packets_per_sec": current,
                "baseline_mean": round(mean, 3),
                "baseline_std": round(std, 3),
                "threshold_std": threshold_std,
                "window_seconds": 300,
            },
            dedupe_key="traffic-anomaly:global",
            affected_segment="global",
            severity_override="low",
            confidence_override="low",
        )
        return [finding] if finding else []
