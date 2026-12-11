"""Telegram notification channel."""

from __future__ import annotations

from typing import Any

import httpx


def send_telegram(config: Any, *, title: str, message: str) -> None:
    token = config.bot_token
    chat_id = config.chat_id
    if not token or not chat_id:
        raise ValueError("Telegram is not configured (bot_token/chat_id missing).")

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    text = f"{title}\n\n{message}"
    # Telegram message limit is 4096 chars.
    if len(text) > 4000:
        text = text[:3997] + "..."

    payload = {
        "chat_id": chat_id,
        "text": text,
        "disable_web_page_preview": True,
    }
    with httpx.Client(timeout=10.0) as client:
        resp = client.post(url, json=payload)
        resp.raise_for_status()
        data = resp.json()
        if not data.get("ok"):
            raise RuntimeError(f"Telegram API error: {data}")
