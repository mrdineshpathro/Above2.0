"""Topology graph construction from passive observations."""

from __future__ import annotations

from typing import Any


def build_topology_graph(devices: list[dict[str, Any]], findings: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Build a simple node/edge graph from observed device inventory.

    This is an evidence-based, best-effort view. It does not claim
    to represent the full physical topology.
    """
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def add_node(node_id: str, **attrs: Any) -> None:
        if node_id not in nodes:
            nodes[node_id] = {"id": node_id, **attrs}
        else:
            nodes[node_id].update({k: v for k, v in attrs.items() if v is not None})

    add_node("network", label="Observed Network", kind="network")

    for d in devices:
        mac = d.get("mac")
        if not mac:
            continue
        add_node(
            mac,
            label=mac,
            kind="device",
            vendor=d.get("vendor"),
            device_type=d.get("device_type"),
            risk_score=d.get("risk_score", 0),
            trusted=d.get("is_trusted", False),
        )
        for vlan in d.get("vlans") or []:
            vlan_node = f"vlan:{vlan}"
            add_node(vlan_node, label=f"VLAN {vlan}", kind="vlan")
            edges.append({"source": mac, "target": vlan_node, "type": "member", "confidence": "high", "protocol": "VLAN"})
            edges.append({"source": vlan_node, "target": "network", "type": "segment", "confidence": "high", "protocol": "VLAN"})
        for ip in (d.get("ips") or [])[:3]:
            add_node(ip, label=ip, kind="ip")
            edges.append({"source": mac, "target": ip, "type": "observed-ip", "confidence": "high", "protocol": "ARP/IP"})
        if d.get("device_type") in {"router", "switch", "network-infrastructure", "dhcp-server"}:
            edges.append({"source": mac, "target": "network", "type": "infrastructure", "confidence": d.get("device_type_confidence", "low"), "protocol": ",".join((d.get("protocols") or [])[:3])})

    return {"nodes": list(nodes.values()), "edges": edges[:1000]}
