"""Baseline helpers for defensive detections."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class BaselineStore:
    """In-memory baseline for known-good entities."""

    trusted_macs: set[str] = field(default_factory=set)
    trusted_ips: set[str] = field(default_factory=set)
    trusted_dhcp_servers: set[str] = field(default_factory=set)
    trusted_dns_servers: set[str] = field(default_factory=set)
    trusted_gateways: set[str] = field(default_factory=set)
    trusted_ipv6_routers: set[str] = field(default_factory=set)
    expected_vlans: set[int] = field(default_factory=set)

    @classmethod
    def from_config(cls, config: object) -> "BaselineStore":
        trusted = getattr(config, "trusted", None)
        if trusted is None:
            return cls()
        return cls(
            trusted_macs={str(x).lower() for x in getattr(trusted, "macs", [])},
            trusted_ips={str(x) for x in getattr(trusted, "ips", [])},
            trusted_dhcp_servers={str(x) for x in getattr(trusted, "dhcp_servers", [])},
            trusted_dns_servers={str(x) for x in getattr(trusted, "dns_servers", [])},
            trusted_gateways={str(x) for x in getattr(trusted, "gateways", [])},
            trusted_ipv6_routers={str(x) for x in getattr(trusted, "ipv6_routers", [])},
        )
