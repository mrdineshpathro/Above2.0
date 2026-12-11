#!/usr/bin/env python3
"""Backward-compatible entrypoint for ABOVE.

This module is kept as a thin shim for compatibility with:
- ``python -m above.above``
- ``from above.above import main``
- legacy imports of helper functions

The actual implementation lives in the modular ``above`` package.
"""

from __future__ import annotations

from above.cli import main as _cli_main
from above.inventory.vendors import VendorLookup

# Backward-compatible banner (no printing at import time).
BANNER = r"""
        ___    __
       /   |  / /_  ____ _   _____
      / /| | / __ \/ __ \ | / / _ \
     / ___ |/ /_/ / /_/ / |/ /  __/
    /_/  |_/_.___/\____/|___/\___/
"""

banner = BANNER  # legacy name

_vendor_lookup = VendorLookup()


def get_mac_vendor(mac_address: str) -> str:
    """Return vendor name for a MAC address (legacy helper)."""
    if not mac_address:
        return "Unknown Vendor"
    vendor = _vendor_lookup.lookup(mac_address)
    return vendor if vendor != "Unknown" else "Unknown Vendor"


def get_mac_from_packet(packet, protocol=None):  # noqa: ANN001, ANN201
    """Extract a best-effort source MAC from a packet (legacy helper)."""
    try:
        from scapy.layers.l2 import Ether, Dot3, CookedLinux
        from scapy.layers.l2 import STP
        from scapy.contrib.dtp import DTP
    except Exception:
        Ether = Dot3 = CookedLinux = STP = DTP = None  # type: ignore

    try:
        if protocol == "STP" and STP is not None and packet.haslayer(STP):
            return str(packet[STP].rootmac)
        if protocol == "DTP" and Dot3 is not None and packet.haslayer(Dot3):
            return packet[Dot3].src
        if Ether is not None and packet.haslayer(Ether):
            return packet[Ether].src
        if CookedLinux is not None and packet.haslayer(CookedLinux):
            return "Unknown (Cooked Capture)"
    except Exception:
        pass
    return "Unknown"


def analyze_pcap(pcap_path: str) -> None:
    """Legacy console PCAP analysis (sanitized, no credential extraction)."""
    from above.core.capture import iter_pcap_packets
    from above.legacy.console import packet_detection

    for packet in iter_pcap_packets(pcap_path):
        packet_detection(packet)


def packet_detection(packet):  # noqa: ANN001, ANN201
    """Legacy console packet detection (sanitized)."""
    from above.legacy.console import packet_detection as _pd

    return _pd(packet)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint (delegates to ABOVE 3.0 CLI)."""
    return _cli_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
