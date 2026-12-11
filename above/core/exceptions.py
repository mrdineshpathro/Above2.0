"""Custom exceptions for ABOVE 3.0."""

from __future__ import annotations


class AboveError(Exception):
    """Base exception for ABOVE."""


class ConfigurationError(AboveError):
    """Invalid or unreadable configuration."""


class CaptureError(AboveError):
    """Packet capture or PCAP reading error."""


class DatabaseError(AboveError):
    """Database operation error."""


class RuleError(AboveError):
    """Detection rule validation or loading error."""


class PluginError(AboveError):
    """Plugin loading or execution error."""


class AIError(AboveError):
    """AI subsystem error."""


class NotificationError(AboveError):
    """Notification delivery error."""


class ReportError(AboveError):
    """Report generation error."""


class PermissionError(AboveError):
    """Insufficient privileges for the requested operation."""
