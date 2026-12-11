"""Packet normalization and metadata extraction.

The processor converts raw Scapy packets into sanitized PacketMeta objects.
It never extracts credentials, passwords, tokens, or raw payload contents.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from above.core.events import PacketMeta
from above.core.logger import get_logger

logger = get_logger("core.processor")


# Protocols we recognize for statistics / filtering.
PROTO_NAMES = {
    "ARP",
    "DHCP",
    "DHCPv6",
    "DNS",
    "mDNS",
    "LLMNR",
    "NBNS",
    "SSDP",
    "ICMP",
    "ICMPv6",
    "TCP",
    "UDP",
    "IPv4",
    "IPv6",
    "LLDP",
    "CDP",
    "STP",
    "RSTP",
    "DTP",
    "VLAN",
    "HSRP",
    "VRRP",
    "OSPF",
    "BGP",
    "EIGRP",
    "SNMP",
    "Modbus",
    "IGMP",
    "EAPOL",
    "MACsec",
    "MNDP",
    "S7COMM",
    "OMRON",
    "TACACS",
}


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except Exception:
        return default


def _mac(value: Any) -> Optional[str]:
    if value is None:
        return None
    s = str(value).strip().lower()
    if not s or s in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}:
        return s if s else None
    return s


def _ip(value: Any) -> Optional[str]:
    if value is None:
        return None
    s = str(value).strip()
    return s or None


def _is_multicast_mac(mac: Optional[str]) -> bool:
    if not mac or len(mac) < 2:
        return False
    try:
        first_octet = int(mac.split(":")[0], 16)
        return bool(first_octet & 0x01)
    except Exception:
        return False


def _is_broadcast_mac(mac: Optional[str]) -> bool:
    return mac == "ff:ff:ff:ff:ff:ff"


class PacketProcessor:
    """Extract sanitized metadata from Scapy packets."""

    def process(self, packet: Any) -> Optional[PacketMeta]:
        """Return PacketMeta for a packet, or None if it cannot be parsed."""
        try:
            return self._process(packet)
        except Exception:
            # Malformed packets must not stop analysis.
            logger.debug("Failed to parse packet", exc_info=True)
            return None

    def _process(self, packet: Any) -> PacketMeta:
        # Lazy imports so base module import doesn't hard-fail without scapy.
        from scapy.layers.l2 import ARP, Dot1Q, Dot3, Ether
        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.inet6 import IPv6, ICMPv6ND_RA, ICMPv6ND_RS
        from scapy.packet import Raw

        ts = datetime.fromtimestamp(float(getattr(packet, "time", 0.0)), timezone.utc)
        length = len(packet) if hasattr(packet, "__len__") else 0

        src_mac = None
        dst_mac = None
        src_ip = None
        dst_ip = None
        src_port = None
        dst_port = None
        vlan_id = None
        protocols: list[str] = []
        info: dict[str, Any] = {}

        if packet.haslayer(Ether):
            src_mac = _mac(packet[Ether].src)
            dst_mac = _mac(packet[Ether].dst)
        elif packet.haslayer(Dot3):
            src_mac = _mac(packet[Dot3].src)
            dst_mac = _mac(packet[Dot3].dst)

        if packet.haslayer(Dot1Q):
            vlan_id = _safe_int(packet[Dot1Q].vlan, 0)
            protocols.append("VLAN")
            info["vlan_id"] = vlan_id

        if packet.haslayer(IP):
            protocols.append("IPv4")
            src_ip = _ip(packet[IP].src)
            dst_ip = _ip(packet[IP].dst)
            info["ip_ttl"] = _safe_int(packet[IP].ttl, 0)

        if packet.haslayer(IPv6):
            protocols.append("IPv6")
            src_ip = src_ip or _ip(packet[IPv6].src)
            dst_ip = dst_ip or _ip(packet[IPv6].dst)

        if packet.haslayer(TCP):
            protocols.append("TCP")
            src_port = _safe_int(packet[TCP].sport)
            dst_port = _safe_int(packet[TCP].dport)
            flags = str(getattr(packet[TCP], "flags", ""))
            info["tcp_flags"] = flags

        if packet.haslayer(UDP):
            protocols.append("UDP")
            src_port = _safe_int(packet[UDP].sport)
            dst_port = _safe_int(packet[UDP].dport)

        if packet.haslayer(ICMP):
            protocols.append("ICMP")
            info["icmp_type"] = _safe_int(packet[ICMP].type)

        # ARP
        if packet.haslayer(ARP):
            protocols.append("ARP")
            src_mac = _mac(packet[ARP].hwsrc) or src_mac
            dst_mac = _mac(packet[ARP].hwdst) or dst_mac
            src_ip = _ip(packet[ARP].psrc) or src_ip
            dst_ip = _ip(packet[ARP].pdst) or dst_ip
            info["arp_op"] = _safe_int(packet[ARP].op)
            info["arp_is_gratuitous"] = bool(
                packet[ARP].op in (1, 2) and str(packet[ARP].psrc) == str(packet[ARP].pdst)
            )

        # DHCP / BOOTP
        self._extract_dhcp(packet, protocols, info, src_ip)

        # DNS / mDNS / LLMNR / NBNS
        self._extract_dns(packet, protocols, info, src_port, dst_port)

        # ICMPv6 specifics
        if packet.haslayer(ICMPv6ND_RA):
            protocols.append("ICMPv6")
            info["icmpv6_ra"] = True
        if packet.haslayer(ICMPv6ND_RS):
            protocols.append("ICMPv6")
            info["icmpv6_rs"] = True

        # STP / RSTP
        self._extract_stp(packet, protocols, info)

        # LLDP / CDP / DTP / EAPOL / MACsec
        self._extract_l2_discovery(packet, protocols, info)

        # Routing / redundancy
        self._extract_routing(packet, protocols, info)

        # Industrial / management / misc
        self._extract_management(packet, protocols, info, dst_port, src_port)

        # IGMP
        self._extract_igmp(packet, protocols, info)

        # SSDP / MNDP / DHCPv6 hints by port
        if packet.haslayer(UDP):
            dport = _safe_int(packet[UDP].dport)
            sport = _safe_int(packet[UDP].sport)
            if dport == 1900 or sport == 1900:
                protocols.append("SSDP")
            if dport == 5353 or sport == 5353:
                if "mDNS" not in protocols:
                    protocols.append("mDNS")
            if dport == 5355 or sport == 5355:
                if "LLMNR" not in protocols:
                    protocols.append("LLMNR")
            if dport == 137 or sport == 137:
                if "NBNS" not in protocols:
                    protocols.append("NBNS")
            if sport in (546, 547) or dport in (546, 547):
                protocols.append("DHCPv6")
            if sport == 5678 and dport == 5678:
                protocols.append("MNDP")

        # Deduplicate protocols while preserving order.
        seen: set[str] = set()
        uniq: list[str] = []
        for p in protocols:
            if p not in seen:
                uniq.append(p)
                seen.add(p)
        protocols = uniq

        primary = self._primary_protocol(protocols, packet)
        info["is_broadcast"] = _is_broadcast_mac(dst_mac)
        info["is_multicast"] = _is_multicast_mac(dst_mac)

        return PacketMeta(
            ts=ts,
            src_mac=src_mac,
            dst_mac=dst_mac,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=primary,
            protocols=protocols,
            vlan_id=vlan_id,
            length=length,
            info=info,
        )

    def _primary_protocol(self, protocols: list[str], packet: Any) -> str:
        # Prefer the most specific/high-signal protocol.
        priority = [
            "ARP", "DHCP", "DHCPv6", "DNS", "mDNS", "LLMNR", "NBNS",
            "LLDP", "CDP", "STP", "RSTP", "DTP", "HSRP", "VRRP", "OSPF", "BGP", "EIGRP",
            "SNMP", "Modbus", "S7COMM", "OMRON", "TACACS", "EAPOL", "MACsec",
            "ICMPv6", "ICMP", "IGMP", "SSDP", "MNDP",
            "TCP", "UDP", "IPv6", "IPv4", "VLAN",
        ]
        for name in priority:
            if name in protocols:
                return name
        if protocols:
            return protocols[0]
        return "OTHER"

    def _extract_dhcp(self, packet: Any, protocols: list[str], info: dict[str, Any], src_ip: Optional[str]) -> None:
        try:
            from scapy.layers.dhcp import BOOTP, DHCP
        except Exception:
            return
        if not packet.haslayer(DHCP):
            return
        protocols.append("DHCP")
        try:
            options = packet[DHCP].options or []
            msg_type = None
            requested_ip = None
            hostname = None
            for opt in options:
                if isinstance(opt, tuple):
                    if opt[0] == "message-type":
                        msg_type = opt[1]
                    elif opt[0] == "requested_addr":
                        requested_ip = str(opt[1])
                    elif opt[0] == "hostname":
                        val = opt[1]
                        if isinstance(val, bytes):
                            hostname = val.decode("utf-8", errors="replace").strip()[:128]
                        else:
                            hostname = str(val).strip()[:128]
            # Normalize hostname: treat as untrusted label, keep minimal metadata.
            if hostname:
                info["dhcp_hostname"] = "".join(ch for ch in hostname if ch.isprintable())[:128]
            if requested_ip:
                info["dhcp_requested_ip"] = requested_ip
            if msg_type is not None:
                info["dhcp_message_type"] = _safe_int(msg_type)
                names = {1: "discover", 2: "offer", 3: "request", 4: "decline", 5: "ack", 6: "nak", 8: "inform"}
                info["dhcp_message_name"] = names.get(_safe_int(msg_type), str(msg_type))
            if packet.haslayer(BOOTP):
                info["bootp_op"] = _safe_int(packet[BOOTP].op)
                yiaddr = str(getattr(packet[BOOTP], "yiaddr", ""))
                if yiaddr and yiaddr != "0.0.0.0":
                    info["dhcp_yiaddr"] = yiaddr
        except Exception:
            logger.debug("DHCP parse error", exc_info=True)

    def _extract_dns(self, packet: Any, protocols: list[str], info: dict[str, Any], src_port: Optional[int], dst_port: Optional[int]) -> None:
        try:
            from scapy.layers.dns import DNS, DNSQR
        except Exception:
            return
        if not packet.haslayer(DNS):
            # Still label obvious UDP ports as DNS-like.
            if dst_port == 53 or src_port == 53:
                protocols.append("DNS")
            return
        protocols.append("DNS")
        try:
            dns = packet[DNS]
            info["dns_qr"] = bool(getattr(dns, "qr", 0))
            info["dns_opcode"] = _safe_int(getattr(dns, "opcode", 0))
            info["dns_rcode"] = _safe_int(getattr(dns, "rcode", 0))
            qname = None
            qtype = None
            if packet.haslayer(DNSQR) and getattr(dns, "qd", None):
                qd = dns.qd
                raw = getattr(qd, "qname", b"")
                if isinstance(raw, bytes):
                    qname = raw.decode("utf-8", errors="replace").rstrip(".")
                else:
                    qname = str(raw).rstrip(".")
                qtype = _safe_int(getattr(qd, "qtype", 0))
            if qname:
                # Sanitize/limit: DNS names are untrusted input.
                qname = "".join(ch for ch in qname if ch.isprintable())
                info["dns_qname"] = qname[:255]
                info["dns_qname_length"] = len(qname)
                info["dns_label_count"] = len([x for x in qname.split(".") if x])
                info["dns_has_long_label"] = any(len(x) > 63 for x in qname.split("."))
                info["dns_has_high_entropy"] = _looks_high_entropy(qname)
            if qtype is not None:
                info["dns_qtype"] = qtype
        except Exception:
            logger.debug("DNS parse error", exc_info=True)

    def _extract_stp(self, packet: Any, protocols: list[str], info: dict[str, Any]) -> None:
        try:
            from scapy.layers.l2 import STP
        except Exception:
            return
        if not packet.haslayer(STP):
            return
        protocols.append("STP")
        try:
            stp = packet[STP]
            info["stp_root_id"] = str(getattr(stp, "rootid", ""))
            info["stp_root_mac"] = str(getattr(stp, "rootmac", ""))
            info["stp_bridge_id"] = str(getattr(stp, "bridgeid", ""))
            info["stp_bridge_mac"] = str(getattr(stp, "bridgemac", ""))
            info["stp_port_id"] = _safe_int(getattr(stp, "portid", 0))
            info["stp_path_cost"] = _safe_int(getattr(stp, "pathcost", 0))
        except Exception:
            logger.debug("STP parse error", exc_info=True)

    def _extract_l2_discovery(self, packet: Any, protocols: list[str], info: dict[str, Any]) -> None:
        # LLDP
        try:
            from scapy.contrib.lldp import (
                LLDPDU,
                LLDPDUManagementAddress,
                LLDPDUPortID,
                LLDPDUSystemDescription,
                LLDPDUSystemName,
            )
            if packet.haslayer(LLDPDU):
                protocols.append("LLDP")
                if packet.haslayer(LLDPDUSystemName):
                    name = packet[LLDPDUSystemName].system_name
                    info["lldp_system_name"] = _safe_text(name, 256)
                if packet.haslayer(LLDPDUSystemDescription):
                    desc = packet[LLDPDUSystemDescription].description
                    info["lldp_system_description"] = _safe_text(desc, 512)
                if packet.haslayer(LLDPDUPortID):
                    pid = packet[LLDPDUPortID].id
                    info["lldp_port_id"] = _safe_text(pid, 128)
                if packet.haslayer(LLDPDUManagementAddress):
                    mgmt = getattr(packet[LLDPDUManagementAddress], "management_address", b"")
                    if isinstance(mgmt, (bytes, bytearray)):
                        if len(mgmt) == 4:
                            info["lldp_mgmt_ip"] = ".".join(str(b) for b in mgmt)
                        elif len(mgmt) == 16:
                            import ipaddress
                            try:
                                info["lldp_mgmt_ip"] = str(ipaddress.IPv6Address(bytes(mgmt)))
                            except Exception:
                                pass
        except Exception:
            pass

        # CDP
        try:
            from scapy.contrib.cdp import (
                CDPAddrRecordIPv4,
                CDPMsgDeviceID,
                CDPMsgPlatform,
                CDPMsgPortID,
                CDPMsgSoftwareVersion,
                CDPv2_HDR,
            )
            if packet.haslayer(CDPv2_HDR):
                protocols.append("CDP")
                if packet.haslayer(CDPMsgDeviceID):
                    info["cdp_device_id"] = _safe_text(packet[CDPMsgDeviceID].val, 256)
                if packet.haslayer(CDPMsgPortID):
                    info["cdp_port_id"] = _safe_text(packet[CDPMsgPortID].iface, 128)
                if packet.haslayer(CDPMsgPlatform):
                    info["cdp_platform"] = _safe_text(packet[CDPMsgPlatform].val, 256)
                if packet.haslayer(CDPMsgSoftwareVersion):
                    # Software version is sensitive-ish metadata; keep but truncate and mark.
                    info["cdp_software_version"] = _safe_text(packet[CDPMsgSoftwareVersion].val, 256)
                if packet.haslayer(CDPAddrRecordIPv4):
                    info["cdp_ip"] = str(packet[CDPAddrRecordIPv4].addr)
        except Exception:
            pass

        # DTP
        try:
            from scapy.contrib.dtp import DTP
            if packet.haslayer(DTP):
                protocols.append("DTP")
        except Exception:
            pass

        # EAPOL / MACsec
        try:
            from scapy.layers.eap import EAPOL
            if packet.haslayer(EAPOL):
                protocols.append("EAPOL")
                info["eapol_version"] = _safe_int(getattr(packet[EAPOL], "version", 0))
        except Exception:
            pass
        try:
            from scapy.contrib.macsec import MACsec
            if packet.haslayer(MACsec):
                protocols.append("MACsec")
        except Exception:
            pass

    def _extract_routing(self, packet: Any, protocols: list[str], info: dict[str, Any]) -> None:
        # HSRP
        try:
            from scapy.layers.hsrp import HSRP
            if packet.haslayer(HSRP):
                protocols.append("HSRP")
                info["hsrp_group"] = _safe_int(getattr(packet[HSRP], "group", 0))
                info["hsrp_priority"] = _safe_int(getattr(packet[HSRP], "priority", 0))
                info["hsrp_state"] = _safe_int(getattr(packet[HSRP], "state", 0))
                info["hsrp_virtual_ip"] = str(getattr(packet[HSRP], "virtualIP", ""))
                # Do NOT extract auth field content.
                auth = getattr(packet[HSRP], "auth", b"")
                if auth:
                    info["hsrp_auth_present"] = True
        except Exception:
            pass
        # HSRPv2 (UDP 1985, multicast 224.0.0.102) heuristic.
        try:
            from scapy.layers.inet import IP, UDP
            if packet.haslayer(UDP) and packet.haslayer(IP):
                if str(packet[IP].dst) == "224.0.0.102" and _safe_int(packet[UDP].dport) == 1985:
                    if "HSRP" not in protocols:
                        protocols.append("HSRP")
                    info["hsrp_version"] = 2
        except Exception:
            pass

        # VRRP
        try:
            from scapy.layers.vrrp import VRRP
            if packet.haslayer(VRRP):
                protocols.append("VRRP")
                info["vrrp_version"] = 2
                info["vrrp_vrid"] = _safe_int(getattr(packet[VRRP], "vrid", 0))
                info["vrrp_priority"] = _safe_int(getattr(packet[VRRP], "priority", 0))
                info["vrrp_virtual_ips"] = [str(x) for x in getattr(packet[VRRP], "addrlist", [])]
                # Never extract auth1/auth2.
                info["vrrp_auth_type"] = _safe_int(getattr(packet[VRRP], "authtype", 0))
        except Exception:
            pass
        try:
            from scapy.layers.vrrp import VRRPv3
            if packet.haslayer(VRRPv3):
                protocols.append("VRRP")
                info["vrrp_version"] = 3
                info["vrrp_vrid"] = _safe_int(getattr(packet[VRRPv3], "vrid", 0))
                info["vrrp_priority"] = _safe_int(getattr(packet[VRRPv3], "priority", 0))
                info["vrrp_virtual_ips"] = [str(x) for x in getattr(packet[VRRPv3], "addrlist", [])]
        except Exception:
            pass

        # OSPF
        try:
            from scapy.contrib.ospf import OSPF_Hdr
            if packet.haslayer(OSPF_Hdr):
                protocols.append("OSPF")
                info["ospf_area"] = str(getattr(packet[OSPF_Hdr], "area", ""))
                info["ospf_router_id"] = str(getattr(packet[OSPF_Hdr], "src", ""))
                info["ospf_auth_type"] = _safe_int(getattr(packet[OSPF_Hdr], "authtype", 0))
                # Never extract authdata.
        except Exception:
            pass

        # EIGRP
        try:
            from scapy.contrib.eigrp import EIGRP, EIGRPAuthData
            if packet.haslayer(EIGRP):
                protocols.append("EIGRP")
                info["eigrp_asn"] = _safe_int(getattr(packet[EIGRP], "asn", 0))
                info["eigrp_opcode"] = _safe_int(getattr(packet[EIGRP], "opcode", 0))
                if packet.haslayer(EIGRPAuthData):
                    info["eigrp_auth_present"] = True
                    info["eigrp_auth_type"] = _safe_int(getattr(packet[EIGRPAuthData], "authtype", 0))
                else:
                    info["eigrp_auth_present"] = False
        except Exception:
            pass

        # BGP
        try:
            from scapy.contrib.bgp import BGPHeader, BGPOpen
            if packet.haslayer(BGPHeader):
                protocols.append("BGP")
                if packet.haslayer(BGPOpen):
                    info["bgp_asn"] = _safe_int(getattr(packet[BGPOpen], "my_as", 0))
                    info["bgp_hold_time"] = _safe_int(getattr(packet[BGPOpen], "hold_time", 0))
                    info["bgp_id"] = str(getattr(packet[BGPOpen], "bgp_id", ""))
        except Exception:
            pass

        # GLBP heuristic (UDP 3222 to 224.0.0.102).
        try:
            from scapy.layers.inet import IP, UDP
            if packet.haslayer(UDP) and packet.haslayer(IP):
                if str(packet[IP].dst) == "224.0.0.102" and _safe_int(packet[UDP].dport) == 3222:
                    protocols.append("GLBP")
        except Exception:
            pass

    def _extract_management(self, packet: Any, protocols: list[str], info: dict[str, Any], dst_port: Optional[int], src_port: Optional[int]) -> None:
        # SNMP
        try:
            from scapy.layers.snmp import SNMP
            if packet.haslayer(SNMP):
                protocols.append("SNMP")
                version = _safe_int(getattr(packet[SNMP], "version", 0))
                # Scapy maps: 0=v1, 1=v2c, 3=v3 (common mapping)
                version_name = {0: "v1", 1: "v2c", 3: "v3"}.get(version, str(version))
                info["snmp_version"] = version_name
                # NEVER extract community string.
        except Exception:
            pass
        if (dst_port == 161 or src_port == 161 or dst_port == 162 or src_port == 162) and "SNMP" not in protocols:
            protocols.append("SNMP")
            info.setdefault("snmp_version", "unknown")

        # Modbus
        try:
            from scapy.contrib.modbus import ModbusADURequest, ModbusADUResponse
            if packet.haslayer(ModbusADURequest):
                protocols.append("Modbus")
                info["modbus_type"] = "request"
                info["modbus_unit_id"] = _safe_int(getattr(packet[ModbusADURequest], "unitId", 0))
                info["modbus_trans_id"] = _safe_int(getattr(packet[ModbusADURequest], "transId", 0))
            if packet.haslayer(ModbusADUResponse):
                protocols.append("Modbus")
                info["modbus_type"] = "response"
                info["modbus_unit_id"] = _safe_int(getattr(packet[ModbusADUResponse], "unitId", 0))
                info["modbus_trans_id"] = _safe_int(getattr(packet[ModbusADUResponse], "transId", 0))
        except Exception:
            pass

        # S7COMM / OMRON heuristics by port
        if dst_port == 102 or src_port == 102:
            protocols.append("S7COMM")
        if dst_port == 9600 or src_port == 9600:
            protocols.append("OMRON")

        # TACACS
        try:
            from scapy.contrib.tacacs import TacacsHeader
            if packet.haslayer(TacacsHeader):
                protocols.append("TACACS")
                info["tacacs_type"] = _safe_int(getattr(packet[TacacsHeader], "type", 0))
        except Exception:
            pass

    def _extract_igmp(self, packet: Any, protocols: list[str], info: dict[str, Any]) -> None:
        import warnings
        # Prefer non-deprecated scapy.layers.igmp (Scapy >= 2.5).
        for mod_name, cls_name in (("scapy.layers.igmp", "IGMP"), ("scapy.contrib.igmp", "IGMP")):
            try:
                with warnings.catch_warnings():
                    warnings.filterwarnings("ignore", message=r".*scapy.contrib.igmp.*is deprecated.*")
                    mod = __import__(mod_name, fromlist=[cls_name])
                IGMP = getattr(mod, cls_name)
                if packet.haslayer(IGMP):
                    protocols.append("IGMP")
                    info["igmp_type"] = _safe_int(getattr(packet[IGMP], "type", 0))
                    return
            except Exception:
                continue
        # IGMPv3
        for mod_name, cls_name in (("scapy.layers.igmp", "IGMPv3"), ("scapy.contrib.igmpv3", "IGMPv3")):
            try:
                with warnings.catch_warnings():
                    warnings.filterwarnings("ignore", message=r".*scapy.contrib.igmp.*is deprecated.*")
                    mod = __import__(mod_name, fromlist=[cls_name])
                IGMPv3 = getattr(mod, cls_name)
                if packet.haslayer(IGMPv3):
                    protocols.append("IGMP")
                    info["igmp_version"] = 3
                    return
            except Exception:
                continue


def _safe_text(value: Any, max_len: int = 256) -> str:
    """Decode and sanitize a possibly-untrusted protocol string."""
    if isinstance(value, (bytes, bytearray)):
        text = value.decode("utf-8", errors="replace")
    else:
        text = str(value)
    # Strip control chars except basic space.
    text = "".join(ch for ch in text if ch.isprintable() or ch in {" ", "\t"})
    return text.strip()[:max_len]


def _looks_high_entropy(name: str) -> bool:
    """Very small heuristic for suspicious DNS labels (DGA/tunneling hint)."""
    # Remove dots and common separators.
    cleaned = [c for c in name.lower() if c.isalnum()]
    if len(cleaned) < 20:
        return False
    # Character diversity ratio.
    unique = len(set(cleaned))
    ratio = unique / max(len(cleaned), 1)
    # Also check digit ratio.
    digits = sum(1 for c in cleaned if c.isdigit())
    digit_ratio = digits / len(cleaned)
    return ratio > 0.75 and digit_ratio < 0.5 and len(cleaned) >= 30
