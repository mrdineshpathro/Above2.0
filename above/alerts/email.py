"""Email notification channel (SMTP)."""

from __future__ import annotations

import smtplib
from email.message import EmailMessage
from typing import Any


def send_email(config: Any, *, title: str, message: str) -> None:
    if not config.smtp_host:
        raise ValueError("SMTP host is not configured.")
    if not config.from_address:
        raise ValueError("Email from_address is not configured.")
    if not config.to_addresses:
        raise ValueError("Email to_addresses is empty.")

    msg = EmailMessage()
    msg["Subject"] = title
    msg["From"] = config.from_address
    msg["To"] = ", ".join(config.to_addresses)
    msg.set_content(message)

    with smtplib.SMTP(config.smtp_host, int(config.smtp_port), timeout=15) as smtp:
        smtp.ehlo()
        if config.use_tls:
            smtp.starttls()
            smtp.ehlo()
        if config.username:
            smtp.login(config.username, config.password or "")
        smtp.send_message(msg)
