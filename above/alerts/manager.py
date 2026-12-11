"""Alert/notification manager for ABOVE 3.0."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any, Optional

from above.core.events import AlertRecord, Finding, utc_now_iso
from above.core.logger import get_logger
from above.privacy.redaction import redact_sensitive_text

logger = get_logger("alerts.manager")

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class AlertManager:
    def __init__(self, config: Any, db: Any = None) -> None:
        self.config = config
        self.db = db
        self._last_sent: dict[str, float] = {}  # dedupe/cooldown key -> epoch
        self._sent_timestamps: list[float] = []

    def _enabled_channels(self) -> list[str]:
        channels = []
        if self.config.alerts.telegram.enabled:
            channels.append("telegram")
        if self.config.alerts.discord.enabled:
            channels.append("discord")
        if self.config.alerts.email.enabled:
            channels.append("email")
        return channels

    def _severity_ok(self, severity: str, min_severity: str) -> bool:
        return SEVERITY_RANK.get(severity.lower(), 0) >= SEVERITY_RANK.get(min_severity.lower(), 0)

    def _rate_limited(self) -> bool:
        now = time.time()
        window = 60.0
        self._sent_timestamps = [t for t in self._sent_timestamps if now - t <= window]
        return len(self._sent_timestamps) >= int(self.config.alerts.rate_limit_per_minute)

    def _cooldown_ok(self, key: str, cooldown_seconds: int) -> bool:
        now = time.time()
        last = self._last_sent.get(key)
        if last is None:
            return True
        return (now - last) >= cooldown_seconds

    def _mark_sent(self, key: str) -> None:
        now = time.time()
        self._last_sent[key] = now
        self._sent_timestamps.append(now)

    def notify_finding(self, finding: Finding) -> list[dict[str, Any]]:
        """Send notifications for a finding to configured channels."""
        if not self.config.alerts.enabled:
            return []
        results: list[dict[str, Any]] = []
        for channel in self._enabled_channels():
            result = self._notify_channel_for_finding(channel, finding)
            if result:
                results.append(result)
        return results

    def _notify_channel_for_finding(self, channel: str, finding: Finding) -> Optional[dict[str, Any]]:
        channel_cfg = getattr(self.config.alerts, channel)
        if not self._severity_ok(finding.severity, channel_cfg.min_severity):
            return None

        dedupe_key = f"{channel}:{finding.rule_id}:{finding.affected_segment or 'global'}:{finding.title}"
        if not self._cooldown_ok(dedupe_key, int(channel_cfg.cooldown_seconds)):
            return self._record({
                "id": AlertRecord().id,
                "finding_id": finding.id,
                "channel": channel,
                "severity": finding.severity,
                "title": finding.title,
                "message": "(suppressed by cooldown)",
                "status": "suppressed",
                "created_at": utc_now_iso(),
                "dedupe_key": dedupe_key,
            })

        if self._rate_limited():
            return self._record({
                "id": AlertRecord().id,
                "finding_id": finding.id,
                "channel": channel,
                "severity": finding.severity,
                "title": finding.title,
                "message": "(suppressed by rate limit)",
                "status": "suppressed",
                "created_at": utc_now_iso(),
                "dedupe_key": dedupe_key,
            })

        message = self._format_finding_message(finding)
        try:
            self._send(channel, title=f"[ABOVE] {finding.severity.upper()}: {finding.title}", message=message)
            self._mark_sent(dedupe_key)
            return self._record({
                "id": AlertRecord().id,
                "finding_id": finding.id,
                "channel": channel,
                "severity": finding.severity,
                "title": finding.title,
                "message": message,
                "status": "sent",
                "created_at": utc_now_iso(),
                "sent_at": utc_now_iso(),
                "dedupe_key": dedupe_key,
            })
        except Exception as exc:
            logger.warning("Alert delivery failed (%s): %s", channel, exc)
            return self._record({
                "id": AlertRecord().id,
                "finding_id": finding.id,
                "channel": channel,
                "severity": finding.severity,
                "title": finding.title,
                "message": message,
                "status": "failed",
                "created_at": utc_now_iso(),
                "error": str(exc)[:500],
                "dedupe_key": dedupe_key,
            })

    def send_test(self, channel: str = "all") -> dict[str, Any]:
        """Send a test notification."""
        channels = self._enabled_channels() if channel == "all" else [channel]
        results = []
        for ch in channels:
            title = "[ABOVE] Test Notification"
            message = f"This is a test notification from ABOVE 3.0 at {utc_now_iso()}."
            try:
                self._send(ch, title=title, message=message)
                rec = self._record({
                    "id": AlertRecord().id,
                    "finding_id": None,
                    "channel": ch,
                    "severity": "low",
                    "title": title,
                    "message": message,
                    "status": "test",
                    "created_at": utc_now_iso(),
                    "sent_at": utc_now_iso(),
                })
                results.append(rec)
            except Exception as exc:
                rec = self._record({
                    "id": AlertRecord().id,
                    "finding_id": None,
                    "channel": ch,
                    "severity": "low",
                    "title": title,
                    "message": message,
                    "status": "failed",
                    "created_at": utc_now_iso(),
                    "error": str(exc)[:500],
                })
                results.append(rec)
        return {"results": results, "configured_channels": self._enabled_channels()}

    def _format_finding_message(self, finding: Finding) -> str:
        msg = (
            f"Severity: {finding.severity}\n"
            f"Confidence: {finding.confidence}\n"
            f"Rule: {finding.rule_id}\n"
            f"Segment: {finding.affected_segment or 'n/a'}\n"
            f"Time: {finding.last_seen}\n"
            f"Description: {finding.description}\n"
            f"Recommended action: {finding.recommended_action}\n"
        )
        # Redact sensitive-looking tokens from message.
        return redact_sensitive_text(msg)

    def _send(self, channel: str, *, title: str, message: str) -> None:
        if channel == "telegram":
            from above.alerts.telegram import send_telegram
            send_telegram(self.config.alerts.telegram, title=title, message=message)
        elif channel == "discord":
            from above.alerts.discord import send_discord
            send_discord(self.config.alerts.discord, title=title, message=message)
        elif channel == "email":
            from above.alerts.email import send_email
            send_email(self.config.alerts.email, title=title, message=message)
        else:
            raise ValueError(f"Unknown channel: {channel}")

    def _record(self, record: dict[str, Any]) -> dict[str, Any]:
        if self.db is not None:
            try:
                self.db.add_notification(record)
            except Exception:
                logger.exception("Failed to record notification")
        return record
