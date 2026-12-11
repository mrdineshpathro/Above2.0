"""Generic webhook notification channel."""

from __future__ import annotations

from typing import Any

import httpx


def send_webhook(url: str, payload: dict[str, Any], *, headers: dict[str, str] | None = None, timeout: float = 10.0) -> None:
    if not url:
        raise ValueError("Webhook URL is not configured.")
    with httpx.Client(timeout=timeout) as client:
        resp = client.post(url, json=payload, headers=headers or {})
        resp.raise_for_status()
