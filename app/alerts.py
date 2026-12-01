"""Telegram & generic Webhook ops alert dispatcher with cooldown deduplication."""

from __future__ import annotations

import threading
import time
from typing import Any

import httpx

from app.config import settings

_LOCK = threading.Lock()
_DEDUP_UNTIL: dict[str, float] = {}


def send_ops_alert(
    title: str,
    message: str,
    *,
    severity: str = "info",
    dedup_key: str | None = None,
    cooldown_seconds: int = 300,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if dedup_key and cooldown_seconds > 0:
        now = time.monotonic()
        with _LOCK:
            if _DEDUP_UNTIL.get(dedup_key, 0.0) > now:
                return {"sent": False, "suppressed": True}
            _DEDUP_UNTIL[dedup_key] = now + cooldown_seconds

    tg_token = settings.alert_telegram_bot_token.strip()
    tg_chat = settings.alert_telegram_chat_id.strip()
    webhook = settings.alert_webhook_url.strip()
    if not ((tg_token and tg_chat) or webhook):
        return {"sent": False, "reason": "no_channels"}

    text = f"⚡ [MOLIPLY.COM] {title}\n{message}"
    sent = False
    try:
        if tg_token and tg_chat:
            r = httpx.post(
                f"https://api.telegram.org/bot{tg_token}/sendMessage",
                json={"chat_id": tg_chat, "text": text, "disable_web_page_preview": True},
                timeout=6.0,
            )
            sent = sent or (200 <= r.status_code < 300)
        if webhook:
            r = httpx.post(webhook, json={"service": "moliply-relay", "severity": severity, "title": title, "message": message, "text": text, "metadata": metadata or {}}, timeout=6.0)
            sent = sent or (200 <= r.status_code < 300)
    except Exception:  # noqa: BLE001
        pass
    return {"sent": sent}
