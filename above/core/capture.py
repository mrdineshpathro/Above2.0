"""Packet capture and PCAP reading for ABOVE 3.0.

Design goals:
- Streaming / memory-efficient processing.
- Safe validation of capture files.
- Pause/resume/stop controls.
- Multi-interface live capture support.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from above.core.exceptions import CaptureError
from above.core.logger import get_logger

logger = get_logger("core.capture")


@dataclass
class CaptureStats:
    packets_captured: int = 0
    packets_processed: int = 0
    packets_dropped: int = 0
    bytes_captured: int = 0
    errors: int = 0
    started_at: Optional[float] = None
    ended_at: Optional[float] = None

    @property
    def duration_seconds(self) -> float:
        if self.started_at is None:
            return 0.0
        end = self.ended_at or time.time()
        return max(0.0, end - self.started_at)


class CaptureController:
    """Cooperative pause/resume/stop controller shared by capture loops."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._pause = threading.Event()
        self._pause.set()  # not paused

    def stop(self) -> None:
        self._stop.set()
        self._pause.set()  # unblock paused loops

    def pause(self) -> None:
        self._pause.clear()

    def resume(self) -> None:
        self._pause.set()

    @property
    def is_stopped(self) -> bool:
        return self._stop.is_set()

    @property
    def is_paused(self) -> bool:
        return not self._pause.is_set()

    def wait_if_paused(self, timeout: float = 0.5) -> bool:
        """Block while paused. Returns False if stopped."""
        while not self._stop.is_set():
            if self._pause.wait(timeout=timeout):
                return True
        return False


def validate_pcap_path(path: str | Path) -> Path:
    """Validate a PCAP/PCAPNG path for offline analysis."""
    p = Path(path)
    if not p.exists():
        raise CaptureError(f"Capture file not found: {p}")
    if not p.is_file():
        raise CaptureError(f"Capture path is not a file: {p}")
    if not os.access(p, os.R_OK):
        raise CaptureError(f"Capture file is not readable: {p}")
    suffix = p.suffix.lower()
    if suffix not in {".pcap", ".pcapng", ".cap"}:
        logger.warning("Unusual capture extension '%s' for %s; attempting to read anyway", suffix, p)
    if p.stat().st_size == 0:
        raise CaptureError(f"Capture file is empty: {p}")
    return p


def iter_pcap_packets(
    path: str | Path,
    *,
    controller: CaptureController | None = None,
    stats: CaptureStats | None = None,
) -> Iterator:
    """Yield packets from a pcap/pcapng file using streaming reader."""
    from scapy.all import PcapReader  # lazy import

    p = validate_pcap_path(path)
    stats = stats or CaptureStats()
    stats.started_at = stats.started_at or time.time()

    try:
        reader = PcapReader(str(p))
    except Exception as exc:
        raise CaptureError(f"Unable to open capture file {p}: {exc}") from exc

    try:
        for packet in reader:
            if controller and controller.is_stopped:
                break
            if controller and controller.is_paused:
                if not controller.wait_if_paused():
                    break
            stats.packets_captured += 1
            try:
                stats.bytes_captured += len(packet)
            except Exception:
                pass
            yield packet
    except CaptureError:
        raise
    except Exception as exc:
        # Scapy can raise various errors on truncated/corrupt captures.
        raise CaptureError(f"Error while reading capture {p}: {exc}") from exc
    finally:
        stats.ended_at = time.time()
        try:
            reader.close()
        except Exception:
            pass


def sniff_live(
    interface: str | list[str],
    *,
    prn: Callable,
    controller: CaptureController | None = None,
    stats: CaptureStats | None = None,
    bpf_filter: str | None = None,
    timeout: int | None = None,
    max_packets: int | None = None,
    store: bool = False,
    promiscuous: bool = True,
) -> None:
    """Run a live sniff session.

    This is a blocking call. Use `controller.stop()` from another thread to end it.
    Pause is cooperative: while paused, packets are dropped (not processed) until resumed.
    """
    from scapy.all import sniff  # lazy import

    stats = stats or CaptureStats()
    stats.started_at = stats.started_at or time.time()
    controller = controller or CaptureController()

    if isinstance(interface, list) and len(interface) == 1:
        interface = interface[0]

    def _prn(packet):  # noqa: ANN001
        if controller.is_stopped:
            return
        if controller.is_paused:
            stats.packets_dropped += 1
            return
        stats.packets_captured += 1
        try:
            stats.bytes_captured += len(packet)
        except Exception:
            pass
        try:
            prn(packet)
            stats.packets_processed += 1
        except Exception:
            stats.errors += 1
            logger.exception("Packet handler error")

    def _stop_filter(_packet) -> bool:  # noqa: ANN001
        if controller.is_stopped:
            return True
        if max_packets is not None and stats.packets_processed >= max_packets:
            controller.stop()
            return True
        if timeout is not None and stats.started_at is not None:
            if (time.time() - stats.started_at) >= timeout:
                controller.stop()
                return True
        return False

    try:
        sniff(
            iface=interface,
            prn=_prn,
            store=store,
            filter=bpf_filter,
            promisc=promiscuous,
            stop_filter=_stop_filter,
        )
    except PermissionError as exc:
        raise CaptureError(
            f"Insufficient privileges to capture on {interface!r}. "
            "Run with appropriate capture permissions (e.g. root or CAP_NET_RAW/CAP_NET_ADMIN)."
        ) from exc
    except OSError as exc:
        raise CaptureError(f"Capture failed on {interface!r}: {exc}") from exc
    finally:
        stats.ended_at = time.time()


def start_live_capture_thread(
    interface: str | list[str],
    *,
    prn: Callable,
    controller: CaptureController | None = None,
    stats: CaptureStats | None = None,
    bpf_filter: str | None = None,
    timeout: int | None = None,
    max_packets: int | None = None,
    promiscuous: bool = True,
    name: str = "above-capture",
) -> tuple[threading.Thread, CaptureController, CaptureStats]:
    """Start live capture in a daemon thread. Returns (thread, controller, stats)."""
    controller = controller or CaptureController()
    stats = stats or CaptureStats()

    def _run() -> None:
        try:
            sniff_live(
                interface,
                prn=prn,
                controller=controller,
                stats=stats,
                bpf_filter=bpf_filter,
                timeout=timeout,
                max_packets=max_packets,
                store=False,
                promiscuous=promiscuous,
            )
        except Exception:
            logger.exception("Live capture thread terminated with error")

    thread = threading.Thread(target=_run, name=name, daemon=True)
    thread.start()
    return thread, controller, stats
