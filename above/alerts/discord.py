"""Discord webhook notification channel."""

from __future__ import annotations

from typing import Any

import httpx


def send_discord(config: Any, *, title: str, message: str) -> None:
    webhook_url = config.webhook_url
    if not webhook_url:
        raise ValueError("Discord webhook URL is not configured.")

    # Basic Discord webhook payload.
    content = f"**{title}**\n{message}"
    if len(content) > 1900:
        content = content[:1897] + "..."

    payload = {
        "content": content,
        "allowed_mentions": {"parse": []},
    }
    with httpx.Client(timeout=10.0) as client:
        resp = client.post(webhook_url, json=payload)
        resp.raise_for_status()
