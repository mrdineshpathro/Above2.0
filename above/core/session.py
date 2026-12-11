"""Session orchestration for ABOVE 3.0.

Ties together capture, processing, detection, inventory, storage, and alerts.
"""

from __future__ import annotations

import threading
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from above import __version__
from above.core.capture import (
    CaptureController,
    CaptureStats,
    iter_pcap_packets,
    sniff_live,
    validate_pcap_path,
)
from above.core.config import AboveConfig, load_config
from above.core.events import Finding, PacketMeta, SessionSummary, utc_now_iso
from above.core.logger import get_logger
from above.core.processor import PacketProcessor
from above.detection.engine import DetectionEngine
from above.detection.rules import (
    RuleDefinition,
    get_default_rule_definitions,
    load_rules_from_dir,
    merge_rules,
)
from above.inventory.devices import DeviceInventory
from above.inventory.vendors import VendorLookup

logger = get_logger("core.session")


@dataclass
class SessionStats:
    total_packets: int = 0
    total_bytes: int = 0
    malformed_packets: int = 0
    processed_packets: int = 0
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    protocols: Counter = field(default_factory=Counter)
    vlans: Counter = field(default_factory=Counter)
    bandwidth_bytes_per_sec: float = 0.0
    _last_rate_ts: float = 0.0
    _last_rate_bytes: int = 0


class AnalysisSession:
    """A single analysis/monitoring session."""

    def __init__(
        self,
        config: AboveConfig | None = None,
        *,
        rules: list[RuleDefinition] | None = None,
        db: Any = None,
        alert_manager: Any = None,
        on_finding: Callable[[Finding], None] | None = None,
        on_packet: Callable[[PacketMeta], None] | None = None,
    ) -> None:
        self.config = config or load_config()
        self.processor = PacketProcessor()
        self.vendor_lookup = VendorLookup()
        self.inventory = DeviceInventory()
        self.stats = SessionStats()
        self.controller = CaptureController()
        self.capture_stats = CaptureStats()
        self.db = db
        self.alert_manager = alert_manager
        self.on_finding = on_finding
        self.on_packet = on_packet

        # Load rules: defaults + configured rules dir (if exists).
        default_rules = get_default_rule_definitions()
        loaded_rules: list[RuleDefinition] = []
        rules_dir = self._resolve_rules_dir()
        if rules_dir.exists():
            try:
                loaded_rules = load_rules_from_dir(rules_dir)
            except Exception as exc:
                logger.warning("Failed to load rules from %s: %s", rules_dir, exc)
        merged = merge_rules(default_rules, loaded_rules)
        if rules:
            merged = merge_rules(merged, rules)
        self.rules = merged
        expected_vlans = list(self.config.trusted.expected_vlans or [])
        self.detection = DetectionEngine(
            merged,
            trusted=self.config.trusted.model_dump(),
            expected_vlans=expected_vlans,
        )

        self.summary = SessionSummary(source_type="pcap")
        self._lock = threading.Lock()
        self._finding_callbacks: list[Callable[[Finding], None]] = []
        if on_finding:
            self._finding_callbacks.append(on_finding)
        self._packet_callbacks: list[Callable[[PacketMeta], None]] = []
        if on_packet:
            self._packet_callbacks.append(on_packet)

        # Recent events for dashboards (bounded).
        self.recent_events: list[dict[str, Any]] = []
        self._max_recent_events = 500

    def _resolve_rules_dir(self) -> Path:
        # Prefer explicit rules_dir; if relative, try cwd then project root.
        raw = Path(self.config.rules_dir)
        if raw.is_absolute():
            return raw
        cwd_candidate = Path.cwd() / raw
        if cwd_candidate.exists():
            return cwd_candidate
        # Fallback: relative to package / project root.
        pkg_root = Path(__file__).resolve().parents[2]
        return pkg_root / raw

    def add_finding_callback(self, cb: Callable[[Finding], None]) -> None:
        self._finding_callbacks.append(cb)

    def add_packet_callback(self, cb: Callable[[PacketMeta], None]) -> None:
        self._packet_callbacks.append(cb)

    # ------------------------------------------------------------------
    # Processing
    # ------------------------------------------------------------------

    def process_packet(self, packet: Any) -> Optional[PacketMeta]:
        """Process a single raw scapy packet."""
        meta = self.processor.process(packet)
        if meta is None:
            with self._lock:
                self.stats.malformed_packets += 1
                self.stats.total_packets += 1
            return None

        with self._lock:
            self.stats.total_packets += 1
            self.stats.processed_packets += 1
            self.stats.total_bytes += max(0, int(meta.length or 0))
            ts = meta.ts.isoformat()
            if self.stats.first_seen is None or ts < self.stats.first_seen:
                self.stats.first_seen = ts
            if self.stats.last_seen is None or ts > self.stats.last_seen:
                self.stats.last_seen = ts
            for proto in meta.protocols or [meta.protocol]:
                self.stats.protocols[proto] += 1
            if meta.vlan_id is not None:
                self.stats.vlans[str(meta.vlan_id)] += 1

            # Bandwidth rate (simple rolling update).
            now = time.time()
            if self.stats._last_rate_ts == 0.0:
                self.stats._last_rate_ts = now
                self.stats._last_rate_bytes = self.stats.total_bytes
            elif now - self.stats._last_rate_ts >= 1.0:
                delta_bytes = self.stats.total_bytes - self.stats._last_rate_bytes
                delta_t = now - self.stats._last_rate_ts
                self.stats.bandwidth_bytes_per_sec = delta_bytes / max(delta_t, 0.001)
                self.stats._last_rate_ts = now
                self.stats._last_rate_bytes = self.stats.total_bytes

        # Inventory
        device = self.inventory.observe(meta)
        if device and device.vendor == "Unknown":
            vendor = self.vendor_lookup.lookup(device.mac)
            if vendor and vendor != "Unknown":
                self.inventory.set_vendor(device.mac, vendor)
                device.vendor = vendor

        # Mark trusted based on config.
        if device:
            if device.mac.lower() in {m.lower() for m in self.config.trusted.macs}:
                self.inventory.mark_trusted(device.mac, True)
                device.is_trusted = True

        # Detection
        new_or_updated = self.detection.evaluate(meta)

        # Callbacks
        for cb in self._packet_callbacks:
            try:
                cb(meta)
            except Exception:
                logger.debug("packet callback failed", exc_info=True)

        for finding in new_or_updated:
            self._handle_finding(finding)

        # Recent events (bounded).
        event = {
            "ts": meta.ts.isoformat(),
            "protocol": meta.protocol,
            "src_ip": meta.src_ip,
            "dst_ip": meta.dst_ip,
            "src_mac": meta.src_mac,
            "dst_mac": meta.dst_mac,
            "vlan_id": meta.vlan_id,
            "length": meta.length,
        }
        with self._lock:
            self.recent_events.append(event)
            if len(self.recent_events) > self._max_recent_events:
                self.recent_events = self.recent_events[-self._max_recent_events :]

        return meta

    def _handle_finding(self, finding: Finding) -> None:
        for cb in self._finding_callbacks:
            try:
                cb(finding)
            except Exception:
                logger.debug("finding callback failed", exc_info=True)
        if self.db is not None:
            try:
                self.db.upsert_finding(finding, session_id=self.summary.id)
            except Exception:
                logger.exception("Failed to persist finding")
        if self.alert_manager is not None:
            try:
                self.alert_manager.notify_finding(finding)
            except Exception:
                logger.exception("Failed to dispatch alert")

    # ------------------------------------------------------------------
    # High-level run modes
    # ------------------------------------------------------------------

    def analyze_pcap(
        self,
        path: str | Path,
        *,
        session_name: str | None = None,
        persist: bool = True,
    ) -> dict[str, Any]:
        """Analyze a PCAP/PCAPNG file and return the report dict."""
        p = validate_pcap_path(path)
        self.summary = SessionSummary(
            name=session_name or p.name,
            source_type="pcap",
            source_path=str(p),
            started_at=utc_now_iso(),
            status="running",
        )
        if self.db is not None and persist:
            try:
                self.db.create_session(self.summary)
            except Exception:
                logger.exception("Failed to persist session start")

        try:
            for packet in iter_pcap_packets(p, controller=self.controller, stats=self.capture_stats):
                self.process_packet(packet)
            self.summary.status = "completed"
        except Exception as exc:
            self.summary.status = "failed"
            self.summary.notes = str(exc)[:1000]
            raise
        finally:
            self.summary.ended_at = utc_now_iso()
            self._finalize_summary()
            if self.db is not None and persist:
                try:
                    self._persist_session_results()
                except Exception:
                    logger.exception("Failed to persist session results")
        return self.build_report()

    def monitor_live(
        self,
        interface: str | list[str],
        *,
        duration: int | None = None,
        max_packets: int | None = None,
        session_name: str | None = None,
        persist: bool = True,
        bpf_filter: str | None = None,
    ) -> dict[str, Any]:
        """Run a blocking live capture session."""
        iface_name = ",".join(interface) if isinstance(interface, list) else str(interface)
        self.summary = SessionSummary(
            name=session_name or f"live:{iface_name}",
            source_type="live",
            interface=iface_name,
            started_at=utc_now_iso(),
            status="running",
        )
        if self.db is not None and persist:
            try:
                self.db.create_session(self.summary)
            except Exception:
                logger.exception("Failed to persist session start")

        try:
            sniff_live(
                interface,
                prn=self.process_packet,
                controller=self.controller,
                stats=self.capture_stats,
                bpf_filter=bpf_filter,
                timeout=duration,
                max_packets=max_packets,
                store=False,
                promiscuous=self.config.capture.promiscuous,
            )
            self.summary.status = "stopped" if self.controller.is_stopped else "completed"
        except Exception as exc:
            self.summary.status = "failed"
            self.summary.notes = str(exc)[:1000]
            raise
        finally:
            self.summary.ended_at = utc_now_iso()
            self._finalize_summary()
            if self.db is not None and persist:
                try:
                    self._persist_session_results()
                except Exception:
                    logger.exception("Failed to persist session results")
        return self.build_report()

    def _finalize_summary(self) -> None:
        self.summary.total_packets = self.stats.total_packets
        self.summary.total_bytes = self.stats.total_bytes
        self.summary.total_devices = self.inventory.count()
        findings = self.detection.findings
        self.summary.total_findings = len(findings)
        sev = Counter(f.severity for f in findings)
        self.summary.findings_by_severity = {str(k): int(v) for k, v in sev.items()}
        self.summary.protocol_counts = dict(self.stats.protocols)
        self.summary.vlan_counts = dict(self.stats.vlans)
        # Duration
        try:
            if self.summary.started_at and self.summary.ended_at:
                start = datetime.fromisoformat(self.summary.started_at)
                end = datetime.fromisoformat(self.summary.ended_at)
                self.summary.duration_seconds = max(0.0, (end - start).total_seconds())
        except Exception:
            pass

    def _persist_session_results(self) -> None:
        if self.db is None:
            return
        self.db.update_session(self.summary)
        for device in self.inventory.all():
            self.db.upsert_device(device, session_id=self.summary.id)
        for finding in self.detection.findings:
            self.db.upsert_finding(finding, session_id=self.summary.id)
        self.db.record_protocol_stats(self.summary.id, dict(self.stats.protocols))
        self.db.record_traffic_snapshot(
            session_id=self.summary.id,
            total_packets=self.stats.total_packets,
            total_bytes=self.stats.total_bytes,
            bandwidth_bps=self.stats.bandwidth_bytes_per_sec,
        )

    # ------------------------------------------------------------------
    # Report / state
    # ------------------------------------------------------------------

    def build_report(self) -> dict[str, Any]:
        """Build a JSON-serializable report dict (backward compatible keys preserved)."""
        devices = [d.model_dump(mode="json") for d in self.inventory.all()]
        # Normalize device fields for backward compat with v2 report consumers.
        for d in devices:
            d.setdefault("ips", [])
            d.setdefault("names", d.get("hostnames", []))
            d.setdefault("mac", d.get("mac"))
            # v2 used 'names'; keep both.
            if "names" not in d:
                d["names"] = d.get("hostnames", [])
        findings = []
        for f in self.detection.findings:
            item = f.model_dump(mode="json")
            # Backward-compatible keys expected by v2 analysis/tests.
            item.setdefault("rule", item.get("rule_id"))
            item.setdefault("evidence", item.get("evidence"))
            findings.append(item)

        report = {
            "schema_version": 2,
            "above_version": __version__,
            "generated_at": utc_now_iso(),
            "session": self.summary.model_dump(mode="json"),
            # Backward-compatible top-level keys.
            "packets": self.stats.total_packets,
            "first_seen": self.stats.first_seen,
            "last_seen": self.stats.last_seen,
            "protocols": dict(sorted(self.stats.protocols.items())),
            "vlans": dict(sorted(self.stats.vlans.items(), key=lambda x: int(x[0]) if str(x[0]).isdigit() else x[0])),
            "devices": sorted(devices, key=lambda d: d.get("mac") or ""),
            "findings": findings,
            "stats": {
                "total_bytes": self.stats.total_bytes,
                "malformed_packets": self.stats.malformed_packets,
                "processed_packets": self.stats.processed_packets,
                "bandwidth_bytes_per_sec": round(self.stats.bandwidth_bytes_per_sec, 2),
            },
        }
        return report

    def get_dashboard_state(self) -> dict[str, Any]:
        """Return a compact state snapshot for dashboards."""
        report = self.build_report()
        return {
            "session": report["session"],
            "stats": {
                "packets": report["packets"],
                "bytes": self.stats.total_bytes,
                "devices": len(report["devices"]),
                "findings": len(report["findings"]),
                "bandwidth_bytes_per_sec": round(self.stats.bandwidth_bytes_per_sec, 2),
                "first_seen": report["first_seen"],
                "last_seen": report["last_seen"],
            },
            "protocols": report["protocols"],
            "vlans": report["vlans"],
            "recent_events": list(self.recent_events[-100:]),
            "findings": report["findings"][-200:],
            "devices": report["devices"][:500],
            "controller": {
                "paused": self.controller.is_paused,
                "stopped": self.controller.is_stopped,
            },
        }
