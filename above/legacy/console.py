"""Sanitized legacy console modes for ABOVE 3.0.

This preserves the legacy interactive modes (console sniffing, passive ARP,
VLAN search) while removing credential/secret extraction.
"""

from __future__ import annotations

import os
import signal
import sys
from collections import defaultdict
from datetime import datetime
from typing import Optional

from colorama import Fore, Style, init

from above.core.capture import iter_pcap_packets, sniff_live
from above.core.logger import get_logger
from above.core.processor import PacketProcessor
from above.inventory.vendors import VendorLookup

init(autoreset=True)
logger = get_logger("legacy.console")
_vendor = VendorLookup()
_processor = PacketProcessor()

# ---------------------------------------------------------------------------
# Sanitized packet detection (console)
# ---------------------------------------------------------------------------

# Keep a module-level list for optional pcap writing (legacy --output behavior).
packets: list = []
capture_packets: bool = False


def _vendor_for_mac(mac: str) -> str:
    if not mac or mac == "Unknown" or mac.startswith("Unknown "):
        return "N/A"
    v = _vendor.lookup(mac)
    return v if v != "Unknown" else "Unknown"


def _mac_from_packet(packet, protocol=None):  # noqa: ANN001
    try:
        from scapy.layers.l2 import Ether, Dot3, CookedLinux, STP
    except Exception:
        return "Unknown"
    try:
        if protocol == "STP" and packet.haslayer(STP):
            return str(packet[STP].rootmac)
        if protocol == "DTP" and packet.haslayer(Dot3):
            return packet[Dot3].src
        if packet.haslayer(Ether):
            return packet[Ether].src
        if packet.haslayer(CookedLinux):
            return "Unknown (Cooked Capture)"
    except Exception:
        pass
    return "Unknown"


def packet_detection(packet) -> None:  # noqa: ANN001
    """Print sanitized observations for a packet.

    IMPORTANT: This function intentionally does NOT extract or display
    credentials, passwords, SNMP community strings, or auth secrets.
    """
    global packets, capture_packets

    saved = False

    def save_once() -> None:
        nonlocal saved
        if capture_packets and not saved:
            packets.append(packet)
            saved = True

    meta = _processor.process(packet)
    if meta is None:
        return

    protos = set(meta.protocols)

    def mac_line(label: str, mac: str) -> None:
        print(Fore.GREEN + f"[*] {label}: " + Fore.WHITE + mac)
        print(Fore.MAGENTA + "[*] Vendor: " + Fore.WHITE + _vendor_for_mac(mac))

    # Generic header for notable protocols.
    notable = {
        "CDP", "LLDP", "STP", "DTP", "VLAN", "HSRP", "VRRP", "OSPF", "BGP", "EIGRP",
        "SNMP", "DHCP", "DHCPv6", "DNS", "mDNS", "LLMNR", "NBNS", "SSDP", "ICMPv6",
        "ARP", "EAPOL", "MACsec", "Modbus", "S7COMM", "OMRON", "TACACS", "MNDP", "IGMP",
    }
    matched = protos.intersection(notable)
    if not matched:
        return

    save_once()
    print()
    print(Fore.WHITE + f"[+] Detected: {', '.join(sorted(matched))}")
    if meta.src_ip:
        print(Fore.GREEN + "[*] Source IP: " + Fore.WHITE + str(meta.src_ip))
    if meta.dst_ip:
        print(Fore.GREEN + "[*] Destination IP: " + Fore.WHITE + str(meta.dst_ip))
    if meta.src_mac:
        mac_line("Source MAC", meta.src_mac)
    if meta.vlan_id is not None:
        print(Fore.GREEN + "[*] VLAN: " + Fore.WHITE + str(meta.vlan_id))

    # Protocol-specific sanitized notes.
    if "ARP" in protos:
        op = meta.info.get("arp_op")
        if op == 1:
            print(Fore.YELLOW + "[*] ARP Request observed")
        elif op == 2:
            print(Fore.YELLOW + "[*] ARP Reply observed")
        print(Fore.CYAN + "[*] Note: " + Fore.WHITE + "ARP claims are observations; verify conflicts against DHCP/switch records.")

    if "DHCP" in protos:
        msg = meta.info.get("dhcp_message_name")
        if msg:
            print(Fore.YELLOW + f"[*] DHCP message: {msg}")
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Use DHCP snooping; authorize known DHCP servers per segment.")

    if "DHCPv6" in protos:
        print(Fore.YELLOW + "[*] DHCPv6 activity observed")
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Enable DHCPv6 guard/snooping where supported; monitor RA/DHCPv6.")

    if "DNS" in protos:
        qname = meta.info.get("dns_qname")
        if qname:
            print(Fore.GREEN + "[*] DNS query (metadata): " + Fore.WHITE + str(qname)[:120])
        print(Fore.CYAN + "[*] Note: " + Fore.WHITE + "DNS metadata only; no payload inspection.")

    if "mDNS" in protos:
        print(Fore.YELLOW + "[*] mDNS multicast service discovery observed")
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Limit mDNS to trusted segments; monitor for spoofing.")

    if "LLMNR" in protos:
        print(Fore.YELLOW + "[*] LLMNR query observed (name-resolution broadcast)")
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Disable LLMNR where possible; use DNS.")

    if "NBNS" in protos:
        print(Fore.YELLOW + "[*] NBNS/NetBIOS name service traffic observed")
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Disable NBT-NS where possible.")

    if "SSDP" in protos:
        print(Fore.YELLOW + "[*] SSDP/UPnP discovery traffic observed")
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Disable UPnP when unnecessary; monitor multicast discovery.")

    if "STP" in protos:
        print(Fore.GREEN + "[*] STP Root ID: " + Fore.WHITE + str(meta.info.get("stp_root_id", "")))
        print(Fore.GREEN + "[*] STP Root MAC: " + Fore.WHITE + str(meta.info.get("stp_root_mac", "")))
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Enable BPDU Guard/Root Guard on access ports.")

    if "CDP" in protos:
        if meta.info.get("cdp_device_id"):
            print(Fore.GREEN + "[*] CDP Device ID: " + Fore.WHITE + str(meta.info["cdp_device_id"]))
        if meta.info.get("cdp_port_id"):
            print(Fore.GREEN + "[*] CDP Port ID: " + Fore.WHITE + str(meta.info["cdp_port_id"]))
        if meta.info.get("cdp_platform"):
            print(Fore.GREEN + "[*] CDP Platform: " + Fore.WHITE + str(meta.info["cdp_platform"]))
        # Do NOT print software version by default in console; it's sensitive metadata.
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Disable CDP on untrusted ports; restrict to management needs.")

    if "LLDP" in protos:
        if meta.info.get("lldp_system_name"):
            print(Fore.GREEN + "[*] LLDP System Name: " + Fore.WHITE + str(meta.info["lldp_system_name"]))
        if meta.info.get("lldp_port_id"):
            print(Fore.GREEN + "[*] LLDP Port ID: " + Fore.WHITE + str(meta.info["lldp_port_id"]))
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Disable LLDP on untrusted ports where not required.")

    if "DTP" in protos:
        print(Fore.YELLOW + "[*] DTP frame observed (VLAN trunk negotiation)")
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Disable DTP on access ports; set explicit trunk/access mode.")

    if "HSRP" in protos:
        print(Fore.GREEN + "[*] HSRP Group: " + Fore.WHITE + str(meta.info.get("hsrp_group", "")))
        print(Fore.GREEN + "[*] HSRP Priority: " + Fore.WHITE + str(meta.info.get("hsrp_priority", "")))
        if meta.info.get("hsrp_virtual_ip"):
            print(Fore.GREEN + "[*] HSRP Virtual IP: " + Fore.WHITE + str(meta.info.get("hsrp_virtual_ip")))
        if meta.info.get("hsrp_auth_present"):
            print(Fore.YELLOW + "[*] HSRP authentication: present (value not displayed)")
        else:
            print(Fore.YELLOW + "[*] HSRP authentication: not observed in this packet")
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Use authentication, restrict HSRP to trusted interfaces.")

    if "VRRP" in protos:
        print(Fore.GREEN + "[*] VRRP VRID: " + Fore.WHITE + str(meta.info.get("vrrp_vrid", "")))
        print(Fore.GREEN + "[*] VRRP Priority: " + Fore.WHITE + str(meta.info.get("vrrp_priority", "")))
        vips = meta.info.get("vrrp_virtual_ips") or []
        if vips:
            print(Fore.GREEN + "[*] VRRP Virtual IP(s): " + Fore.WHITE + ", ".join(str(v) for v in vips))
        auth_type = meta.info.get("vrrp_auth_type")
        if auth_type not in (None, 0):
            print(Fore.YELLOW + "[*] VRRP authentication: configured (type indicator present; value not displayed)")
        else:
            print(Fore.YELLOW + "[*] VRRP authentication: none observed")
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Use authentication and limit VRRP to trusted segments.")

    if "OSPF" in protos:
        print(Fore.GREEN + "[*] OSPF Area: " + Fore.WHITE + str(meta.info.get("ospf_area", "")))
        print(Fore.GREEN + "[*] OSPF Router ID: " + Fore.WHITE + str(meta.info.get("ospf_router_id", "")))
        auth_type = meta.info.get("ospf_auth_type")
        auth_map = {0: "none", 1: "simple (weak)", 2: "cryptographic"}
        print(Fore.YELLOW + "[*] OSPF auth: " + Fore.WHITE + auth_map.get(auth_type, f"type {auth_type}") + " (secret not displayed)")
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Use cryptographic auth, passive interfaces, and routing adjacency controls.")

    if "EIGRP" in protos:
        print(Fore.GREEN + "[*] EIGRP AS: " + Fore.WHITE + str(meta.info.get("eigrp_asn", "")))
        if meta.info.get("eigrp_auth_present"):
            print(Fore.YELLOW + "[*] EIGRP authentication: present (value not displayed)")
        else:
            print(Fore.YELLOW + "[*] EIGRP authentication: not observed")
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Enable authentication and passive interfaces.")

    if "BGP" in protos:
        if meta.info.get("bgp_asn") is not None:
            print(Fore.GREEN + "[*] BGP AS: " + Fore.WHITE + str(meta.info.get("bgp_asn")))
        if meta.info.get("bgp_id"):
            print(Fore.GREEN + "[*] BGP Router ID: " + Fore.WHITE + str(meta.info.get("bgp_id")))
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Use TCP-AO/MD5 as appropriate, TTL security, and prefix filtering.")

    if "SNMP" in protos:
        print(Fore.GREEN + "[*] SNMP version: " + Fore.WHITE + str(meta.info.get("snmp_version", "unknown")))
        print(Fore.YELLOW + "[*] SNMP credential/community values are not displayed.")
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Prefer SNMPv3 authPriv; restrict SNMP to management hosts.")

    if "Modbus" in protos:
        print(Fore.GREEN + "[*] Modbus type: " + Fore.WHITE + str(meta.info.get("modbus_type", "")))
        print(Fore.GREEN + "[*] Modbus unit ID: " + Fore.WHITE + str(meta.info.get("modbus_unit_id", "")))
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Segment OT networks; restrict Modbus/TCP to authorized devices.")

    if "S7COMM" in protos:
        print(Fore.YELLOW + "[*] S7COMM (Siemens S7) industrial traffic observed")
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Isolate OT networks and restrict access.")

    if "OMRON" in protos:
        print(Fore.YELLOW + "[*] OMRON industrial protocol traffic observed")
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Isolate OT networks and restrict access.")

    if "TACACS" in protos:
        print(Fore.YELLOW + "[*] TACACS+ authentication traffic observed (contents not displayed)")
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Use strong secrets, secure transport, and monitor AAA logs.")

    if "EAPOL" in protos:
        print(Fore.YELLOW + "[*] EAPOL/802.1X authentication traffic observed")
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Use strong EAP methods; enforce 802.1X on access ports.")

    if "MACsec" in protos:
        print(Fore.YELLOW + "[*] MACsec frame observed")

    if "ICMPv6" in protos:
        if meta.info.get("icmpv6_ra"):
            print(Fore.YELLOW + "[*] ICMPv6 Router Advertisement observed")
            print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Use RA Guard on access ports; authorize router sources.")
        if meta.info.get("icmpv6_rs"):
            print(Fore.YELLOW + "[*] ICMPv6 Router Solicitation observed")

    if "IGMP" in protos:
        print(Fore.YELLOW + "[*] IGMP multicast management traffic observed")

    if "MNDP" in protos:
        print(Fore.YELLOW + "[*] MNDP (MikroTik discovery) traffic observed")
        print(Fore.CYAN + "[*] Mitigation: " + Fore.WHITE + "Disable MNDP on untrusted interfaces.")


# ---------------------------------------------------------------------------
# Passive ARP (legacy)
# ---------------------------------------------------------------------------

arp_table: dict[str, dict[str, str]] = defaultdict(lambda: {"mac": "", "type": ""})


def _save_passive_arp(file_name: str = "above_passive_arp.txt") -> None:
    with open(file_name, "w", encoding="utf-8") as f:
        f.write("Above: Passive ARP Host Discovery\n")
        f.write(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("-" * 50 + "\n")
        for ip, info in arp_table.items():
            f.write(f"{ip} - {info['mac']}\n")


def _display_arp_table() -> None:
    print("\033c", end="")
    print(Fore.WHITE + "+" + "-" * 20 + "+" + "-" * 30 + "+" + "-" * 20 + "+")
    print(f"|{'IP Address':<20}|{'MAC Address':<30}|{'ARP Type':<20}|")
    print(Fore.WHITE + "+" + "-" * 20 + "+" + "-" * 30 + "+" + "-" * 20 + "+")
    for ip, info in arp_table.items():
        print(f"|{ip:<20}|{info['mac']:<30}|{info['type']:<20}|")
    print(Fore.WHITE + "+" + "-" * 20 + "+" + "-" * 30 + "+" + "-" * 20 + "+")


def passive_arp_monitor(packet) -> None:  # noqa: ANN001
    from scapy.layers.l2 import ARP

    if not packet.haslayer(ARP):
        return
    ip_address = packet[ARP].psrc
    mac_address = packet[ARP].hwsrc
    if packet[ARP].op == 1:
        arp_type = "ARP Request"
    elif packet[ARP].op == 2:
        arp_type = "ARP Response"
    else:
        arp_type = "Unknown"
    arp_table[ip_address] = {"mac": mac_address, "type": arp_type}
    _display_arp_table()
    _save_passive_arp()


# ---------------------------------------------------------------------------
# VLAN search (legacy)
# ---------------------------------------------------------------------------

vlan_table: dict[int, int] = defaultdict(int)


def _save_vlan_table(file_name: str = "above_discovered_vlan.txt") -> None:
    with open(file_name, "w", encoding="utf-8") as f:
        f.write("Above: Discovered VLAN ID\n")
        f.write(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("-" * 80 + "\n")
        f.write(f"{'VLAN ID':<30}{'Frames Count':<15}{'How to Jump':<40}\n")
        f.write("-" * 80 + "\n")
        for vlan_id, count in vlan_table.items():
            jump_command = f"sudo vconfig add eth0 {vlan_id}"
            f.write(f"{vlan_id:<30}{count:<15}{jump_command:<40}\n")
        f.write("-" * 80 + "\n")


def _display_vlan_table() -> None:
    print("\033c", end="")
    print(Fore.WHITE + "+" + "-" * 30 + "+" + "-" * 15 + "+" + "-" * 40 + "+")
    print(f"|{'VLAN ID':<30}|{'Frames Count':<15}|{'How to Jump':<40}|")
    print(Fore.WHITE + "+" + "-" * 30 + "+" + "-" * 15 + "+" + "-" * 40 + "+")
    for vlan_id, count in vlan_table.items():
        jump_command = f"sudo vconfig add eth0 {vlan_id}"
        print(f"|{vlan_id:<30}|{count:<15}|{jump_command:<40}|")
    print(Fore.WHITE + "+" + "-" * 30 + "+" + "-" * 15 + "+" + "-" * 40 + "+")
    _save_vlan_table()


def _search_vlan_handler(packet) -> None:  # noqa: ANN001
    from scapy.layers.l2 import Dot1Q

    if packet.haslayer(Dot1Q):
        vlan_table[int(packet[Dot1Q].vlan)] += 1
        _display_vlan_table()


# Backward compat alias
search_vlan = _search_vlan_handler


# ---------------------------------------------------------------------------
# Legacy mode runner
# ---------------------------------------------------------------------------


def run_legacy_console_mode(
    *,
    interface: Optional[str],
    timer: Optional[int],
    output: Optional[str],
    input_file: Optional[str],
    passive_arp: bool,
    search_vlan: bool = False,
) -> int:
    global capture_packets, packets
    capture_packets = bool(output)

    if output and (passive_arp or search_vlan):
        print(Fore.RED + "[!] The '--output' argument cannot be used with '--passive-arp' or '--search-vlan'")
        return 2
    if passive_arp and input_file:
        print(Fore.RED + "[!] The '--passive-arp' argument cannot be used with '--input'")
        return 2

    if input_file:
        if search_vlan:
            print("    [+] Analyzing pcap file for VLAN tags...\n")
            for packet in iter_pcap_packets(input_file):
                _search_vlan_handler(packet)
            _display_vlan_table()
        else:
            print("    [+] Analyzing pcap file...\n")
            for packet in iter_pcap_packets(input_file):
                packet_detection(packet)
        return 0

    # Live modes require privileges.
    if os.geteuid() != 0:
        print("    [!] Sniffing traffic requires root privileges. Please run as root.")
        return 1

    def _sigint(_sig, _frame):  # noqa: ANN001
        print("\n[!] CTRL+C pressed. Exiting...")
        _finalize_output(output)
        sys.exit(0)

    signal.signal(signal.SIGINT, _sigint)

    if passive_arp:
        print("    [+] Starting Host Discovery...")
        print(Fore.CYAN + "[*] IP and MAC addresses will be saved to 'above_passive_arp.txt'")
        sniff_live(interface, prn=passive_arp_monitor, timeout=timer, store=False)
        return 0

    if search_vlan:
        print("    [+] Searching for VLAN tags...")
        sniff_live(interface, prn=_search_vlan_handler, timeout=timer, store=False)
        _display_vlan_table()
        return 0

    if interface:
        print("[*] Start Sniffing")
        sniff_live(interface, prn=packet_detection, timeout=timer, store=False)
        _finalize_output(output)
        return 0

    print("    [*] Use --help to see usage instructions")
    return 0


def _finalize_output(output: Optional[str]) -> None:
    global packets
    if packets and output:
        try:
            from scapy.all import wrpcap

            wrpcap(output, packets)
            print(Fore.YELLOW + f"\n[*] Saved {len(packets)} packets to {output}")
        except Exception as e:
            print(Fore.RED + f"Error saving packets to {output}: {e}")
