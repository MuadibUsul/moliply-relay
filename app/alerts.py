"""Async multi-channel ops & risk alert dispatcher with cooldown deduplication.

Natively formats payloads for:
  - Feishu / Lark (`alert_feishu_webhook_url` — interactive card)
  - Enterprise WeChat / 企业微信 (`alert_wecom_webhook_url` — markdown)
  - Slack (`alert_slack_webhook_url` — blocks + text)
  - Telegram (`alert_telegram_bot_token` + `alert_telegram_chat_id`)
  - Generic Webhook (`alert_webhook_url` — structured JSON)
"""

from __future__ import annotations

import threading
import time
from typing import Any

import httpx

from app.config import settings

_LOCK = threading.Lock()
_DEDUP_UNTIL: dict[str, float] = {}


def reset_alert_dedup() -> None:
    with _LOCK:
        _DEDUP_UNTIL.clear()
    try:
        from app.engine.state_store import state_store
        state_store.clear_dedup_prefix("alert:")
    except Exception:  # noqa: BLE001
        pass


def _deliver_all(
    *,
    title: str,
    message: str,
    severity: str,
    metadata: dict[str, Any],
) -> bool:
    tg_token = settings.alert_telegram_bot_token.strip()
    tg_chat = settings.alert_telegram_chat_id.strip()
    feishu = settings.alert_feishu_webhook_url.strip()
    wecom = settings.alert_wecom_webhook_url.strip()
    slack = settings.alert_slack_webhook_url.strip()
    webhook = settings.alert_webhook_url.strip()

    badge = "🚨" if severity in {"critical", "error"} else ("⚠️" if severity == "warning" else "ℹ️")
    text = f"{badge} [MOLIPLY.COM] {title}\n{message}"
    sent = False

    with httpx.Client(timeout=6.0) as client:
        if tg_token and tg_chat:
            try:
                r = client.post(
                    f"https://api.telegram.org/bot{tg_token}/sendMessage",
                    json={"chat_id": tg_chat, "text": text, "disable_web_page_preview": True},
                )
                sent = sent or (200 <= r.status_code < 300)
            except Exception:  # noqa: BLE001
                pass

        if feishu:
            tpl_color = "red" if severity in {"critical", "error"} else ("orange" if severity == "warning" else "blue")
            try:
                r = client.post(
                    feishu,
                    json={
                        "msg_type": "interactive",
                        "card": {
                            "header": {
                                "title": {"tag": "plain_text", "content": f"{badge} MOLIPLY · {title}"},
                                "template": tpl_color,
                            },
                            "elements": [
                                {"tag": "div", "text": {"tag": "lark_md", "content": message}},
                            ],
                        },
                    },
                )
                sent = sent or (200 <= r.status_code < 300)
            except Exception:  # noqa: BLE001
                pass

        if wecom:
            try:
                r = client.post(
                    wecom,
                    json={
                        "msgtype": "markdown",
                        "markdown": {"content": f"### {badge} MOLIPLY · {title}\n> {message}"},
                    },
                )
                sent = sent or (200 <= r.status_code < 300)
            except Exception:  # noqa: BLE001
                pass

        if slack:
            try:
                r = client.post(
                    slack,
                    json={
                        "text": text,
                        "blocks": [
                            {"type": "section", "text": {"type": "mrkdwn", "text": f"*{badge} [MOLIPLY] {title}*\n{message}"}}
                        ],
                    },
                )
                sent = sent or (200 <= r.status_code < 300)
            except Exception:  # noqa: BLE001
                pass

        if webhook:
            try:
                r = client.post(
                    webhook,
                    json={
                        "service": "moliply-relay",
                        "severity": severity,
                        "title": title,
                        "message": message,
                        "text": text,
                        "metadata": metadata,
                    },
                )
                sent = sent or (200 <= r.status_code < 300)
            except Exception:  # noqa: BLE001
                pass

    return sent


def send_ops_alert(
    title: str,
    message: str,
    *,
    severity: str = "info",
    dedup_key: str | None = None,
    cooldown_seconds: int = 300,
    metadata: dict[str, Any] | None = None,
    sync: bool = False,
) -> dict[str, Any]:
    if dedup_key and cooldown_seconds > 0:
        from app.engine.state_store import state_store

        if not state_store.acquire_dedup_window(f"alert:{dedup_key}", cooldown_seconds):
            return {"sent": False, "suppressed": True}

    has_any = any(
        [
            settings.alert_telegram_bot_token.strip() and settings.alert_telegram_chat_id.strip(),
            settings.alert_feishu_webhook_url.strip(),
            settings.alert_wecom_webhook_url.strip(),
            settings.alert_slack_webhook_url.strip(),
            settings.alert_webhook_url.strip(),
        ]
    )
    if not has_any:
        return {"sent": False, "reason": "no_channels"}

    meta = metadata or {}
    if sync:
        ok = _deliver_all(title=title, message=message, severity=severity, metadata=meta)
        return {"sent": ok}

    threading.Thread(
        target=_deliver_all,
        kwargs={"title": title, "message": message, "severity": severity, "metadata": meta},
        daemon=True,
    ).start()
    return {"sent": True, "queued": True}
