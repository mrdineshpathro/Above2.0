"""Plugin interface for ABOVE 3.0.

Plugins are trusted, explicitly installed local Python modules.
They must be enabled in configuration before loading.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class PluginMeta:
    name: str
    version: str = "0.0.0"
    description: str = ""
    plugin_type: str = "generic"  # parser|detection|report|notification|device_classifier|visualization|ai_report_processor
    author: str = ""
    compatible_above: str = ">=3.0.0"
    enabled: bool = False
    path: str = ""
    error: str = ""


class AbovePlugin:
    """Base class for ABOVE plugins."""

    meta: PluginMeta

    def setup(self, config: Any = None) -> None:
        """Called after loading."""

    def teardown(self) -> None:
        """Called on shutdown/unload."""


class DetectionPlugin(AbovePlugin):
    """Plugin that can evaluate packet metadata and return findings."""

    def evaluate(self, packet_meta: Any) -> list[Any]:
        return []


class ReportPlugin(AbovePlugin):
    """Plugin that can render/export a report."""

    def render(self, report: dict[str, Any], output_path: str) -> str:
        raise NotImplementedError


class NotificationPlugin(AbovePlugin):
    """Plugin that can send notifications."""

    def send(self, *, title: str, message: str, severity: str = "low") -> None:
        raise NotImplementedError
