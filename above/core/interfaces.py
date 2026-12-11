"""Network interface discovery for ABOVE 3.0."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from above.core.logger import get_logger

logger = get_logger("core.interfaces")


@dataclass
class InterfaceInfo:
    name: str
    description: str = ""
    mac: str = ""
    ipv4: list[str] = None  # type: ignore[assignment]
    ipv6: list[str] = None  # type: ignore[assignment]
    is_up: bool = False
    is_loopback: bool = False

    def __post_init__(self) -> None:
        if self.ipv4 is None:
            self.ipv4 = []
        if self.ipv6 is None:
            self.ipv6 = []

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def list_interfaces() -> list[InterfaceInfo]:
    """Return available network interfaces.

    Uses Scapy when available, with psutil as a supplemental source.
    Never raises for missing permissions; returns best-effort results.
    """
    results: dict[str, InterfaceInfo] = {}

    # psutil first (no privileges needed).
    try:
        import psutil

        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        for name, st in stats.items():
            info = results.setdefault(name, InterfaceInfo(name=name))
            info.is_up = bool(getattr(st, "isup", False))
            # Loopback heuristic
            info.is_loopback = name.lower().startswith("lo")
            for addr in addrs.get(name, []):
                family = getattr(addr.family, "name", str(addr.family))
                if family == "AF_INET" and addr.address:
                    if addr.address not in info.ipv4:
                        info.ipv4.append(addr.address)
                elif family == "AF_INET6" and addr.address:
                    # Strip scope id.
                    ip6 = addr.address.split("%")[0]
                    if ip6 not in info.ipv6:
                        info.ipv6.append(ip6)
                elif family in {"AF_LINK", "AF_PACKET"} and addr.address:
                    if not info.mac:
                        info.mac = addr.address
    except Exception as exc:
        logger.debug("psutil interface enumeration failed: %s", exc)

    # Scapy enrichment (may provide better capture names on some platforms).
    try:
        from scapy.all import conf

        for iface in conf.ifaces.values():
            name = getattr(iface, "name", None) or getattr(iface, "network_name", None)
            if not name:
                continue
            info = results.setdefault(str(name), InterfaceInfo(name=str(name)))
            desc = getattr(iface, "description", "") or ""
            if desc and not info.description:
                info.description = str(desc)
            mac = getattr(iface, "mac", "") or ""
            if mac and not info.mac:
                info.mac = str(mac)
            ip = getattr(iface, "ip", None)
            if ip and str(ip) not in info.ipv4:
                info.ipv4.append(str(ip))
            # Scapy marks loopback inconsistently; keep psutil's value if set.
            if str(name).lower().startswith("lo"):
                info.is_loopback = True
    except Exception as exc:
        logger.debug("Scapy interface enumeration failed: %s", exc)

    # Sort: up/non-loopback first, then name.
    items = list(results.values())
    items.sort(key=lambda i: (not i.is_up, i.is_loopback, i.name.lower()))
    return items


def get_interface_names() -> list[str]:
    return [i.name for i in list_interfaces()]


def resolve_interfaces(
    interface: str | None = None,
    interfaces: list[str] | None = None,
) -> list[str]:
    """Resolve a single interface or list into a validated list of names.

    If neither is provided, returns an empty list (caller decides default).
    """
    selected: list[str] = []
    if interface:
        selected.append(interface)
    if interfaces:
        for name in interfaces:
            if name and name not in selected:
                selected.append(name)

    # Deduplicate preserving order.
    seen: set[str] = set()
    out: list[str] = []
    for name in selected:
        if name not in seen:
            out.append(name)
            seen.add(name)
    return out
