"""Unified upstream CredentialProvider abstraction.

Supports three upstream authentication modes under one clean interface:
  1. `api_key`     — Commercial API keys (Anthropic / OpenAI / Gemini / Bedrock proxy)
  2. `oauth_token` — Subscription-account OAuth token reverse-proxy with proactive
                     refresh, per-channel async refresh lock (no thundering herd),
                     and automatic `AUTH_EXPIRED` marking + ops alert on refresh failure.
  3. `cce_pool`    — Direct bridge to an idle subscription profile managed by CCE,
                     reusing CCE's sealed credentials and sticky residential egress.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.models import RelayChannel, utcnow
from app.alerts import send_ops_alert
from app.crypto import decrypt_text, encrypt_text

logger = logging.getLogger(__name__)

_REFRESH_LOCKS: dict[int, asyncio.Lock] = {}


def _lock_for_channel(channel_id: int) -> asyncio.Lock:
    lock = _REFRESH_LOCKS.get(channel_id)
    if lock is None:
        lock = asyncio.Lock()
        _REFRESH_LOCKS[channel_id] = lock
    return lock


@dataclass
class ResolvedCredential:
    secret: str
    auth_scheme: str  # "x-api-key" | "bearer" | "x-goog-api-key"
    extra_headers: dict[str, str] = field(default_factory=dict)
    proxy_url: str | None = None
    refreshable: bool = False


class CredentialError(RuntimeError):
    """Raised when a channel's upstream credential cannot be resolved or refreshed."""


def _decrypt_json(ciphertext: str) -> dict[str, Any]:
    if not ciphertext:
        return {}
    raw = decrypt_text(ciphertext)
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except ValueError:
        return {}


def _decrypt_proxy(channel: RelayChannel) -> str | None:
    if not channel.proxy_url_enc:
        return None
    val = decrypt_text(channel.proxy_url_enc).strip()
    return val or None


def _default_scheme(protocol: str, auth_type: str) -> str:
    if auth_type == "oauth_token" or auth_type == "cce_pool":
        return "bearer"
    if protocol == "anthropic":
        return "x-api-key"
    if protocol == "gemini":
        return "x-goog-api-key"
    return "bearer"


def _parse_iso(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            return dt.replace(tzinfo=None)
        return dt
    except ValueError:
        return None


async def resolve_channel_credential(
    db: Session,
    channel: RelayChannel,
    *,
    force_refresh: bool = False,
) -> ResolvedCredential:
    """Resolve active upstream auth material & sticky egress proxy for a channel."""
    auth_type = (channel.auth_type or "api_key").strip().lower()
    proxy_url = _decrypt_proxy(channel)

    if auth_type == "api_key":
        secret = decrypt_text(channel.api_key_enc).strip() if channel.api_key_enc else ""
        if not secret:
            raise CredentialError(f"channel {channel.name} missing api_key")
        creds_meta = _decrypt_json(channel.credentials_enc)
        extra_headers = creds_meta.get("extra_headers") if isinstance(creds_meta.get("extra_headers"), dict) else {}
        scheme = _default_scheme(channel.protocol, auth_type)
        if channel.protocol == "anthropic" and channel.base_url.startswith("https://openrouter.ai/"):
            scheme = "bearer"
        return ResolvedCredential(
            secret=secret,
            auth_scheme=scheme,
            extra_headers={str(k): str(v) for k, v in extra_headers.items()},
            proxy_url=proxy_url,
            refreshable=False,
        )

    if auth_type == "oauth_token":
        creds = _decrypt_json(channel.credentials_enc)
        access_token = str(creds.get("access_token") or "").strip()
        refresh_token = str(creds.get("refresh_token") or "").strip()
        token_url = str(creds.get("token_url") or "").strip()
        expires_at = channel.token_expires_at or _parse_iso(creds.get("expires_at"))
        needs_refresh = force_refresh or (
            expires_at is not None and expires_at <= (utcnow() + timedelta(minutes=5))
        )

        if (needs_refresh or not access_token) and refresh_token and token_url:
            access_token = await _refresh_oauth_token_locked(db, channel, creds, proxy_url=proxy_url)

        if not access_token:
            raise CredentialError(f"oauth channel {channel.name} has no valid access_token")

        extra_headers = creds.get("extra_headers") if isinstance(creds.get("extra_headers"), dict) else {}
        scheme = str(creds.get("auth_scheme") or _default_scheme(channel.protocol, auth_type))
        return ResolvedCredential(
            secret=access_token,
            auth_scheme=scheme,
            extra_headers={str(k): str(v) for k, v in extra_headers.items()},
            proxy_url=proxy_url,
            refreshable=bool(refresh_token and token_url),
        )

    if auth_type == "cce_pool":
        creds = _decrypt_json(channel.credentials_enc)
        access_token = str(creds.get("access_token") or "").strip()
        local_port = creds.get("local_proxy_port")
        if local_port and not proxy_url:
            cce_host = os.environ.get("CCE_EGRESS_HOST", "host.docker.internal")
            proxy_url = f"socks5://{cce_host}:{int(local_port)}"
        if not access_token:
            # Fallback to api_key_enc if operator sealed the OAuth bearer there.
            access_token = decrypt_text(channel.api_key_enc).strip() if channel.api_key_enc else ""
        if not access_token:
            raise CredentialError(f"cce_pool channel {channel.name} missing access_token")
        extra_headers = creds.get("extra_headers") if isinstance(creds.get("extra_headers"), dict) else {}
        return ResolvedCredential(
            secret=access_token,
            auth_scheme="bearer",
            extra_headers={str(k): str(v) for k, v in extra_headers.items()},
            proxy_url=proxy_url,
            refreshable=False,
        )

    raise CredentialError(f"unsupported auth_type={auth_type}")


async def _refresh_oauth_token_locked(
    db: Session,
    channel: RelayChannel,
    creds: dict[str, Any],
    *,
    proxy_url: str | None = None,
) -> str:
    """Single-flight OAuth token refresh protected by a per-channel async lock."""
    lock = _lock_for_channel(channel.id)
    async with lock:
        # Re-read channel in case another coroutine just refreshed it while we waited.
        db.refresh(channel)
        latest_creds = _decrypt_json(channel.credentials_enc) or creds
        latest_exp = channel.token_expires_at or _parse_iso(latest_creds.get("expires_at"))
        if latest_creds.get("access_token") and latest_exp and latest_exp > (utcnow() + timedelta(minutes=5)):
            return str(latest_creds["access_token"]).strip()

        token_url = str(latest_creds.get("token_url") or "").strip()
        refresh_token = str(latest_creds.get("refresh_token") or "").strip()
        client_id = str(latest_creds.get("client_id") or "").strip()
        client_secret = str(latest_creds.get("client_secret") or "").strip()
        if not token_url or not refresh_token:
            raise CredentialError("missing token_url or refresh_token")

        form: dict[str, str] = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
        }
        if client_id:
            form["client_id"] = client_id
        if client_secret:
            form["client_secret"] = client_secret

        try:
            async with httpx.AsyncClient(proxy=proxy_url, timeout=15.0) as client:
                resp = await client.post(token_url, data=form)
            if resp.status_code >= 400:
                raise CredentialError(f"refresh failed status={resp.status_code}")
            data = resp.json()
            new_access = str(data.get("access_token") or "").strip()
            if not new_access:
                raise CredentialError("refresh response missing access_token")
            expires_in = int(data.get("expires_in") or 3600)
            new_exp = utcnow() + timedelta(seconds=max(60, expires_in))

            latest_creds["access_token"] = new_access
            if data.get("refresh_token"):
                latest_creds["refresh_token"] = str(data["refresh_token"]).strip()
            latest_creds["expires_at"] = new_exp.isoformat()

            channel.credentials_enc = encrypt_text(json.dumps(latest_creds))
            channel.token_expires_at = new_exp
            channel.status = "ACTIVE"
            channel.last_error = ""
            db.add(channel)
            db.commit()
            return new_access
        except Exception as exc:  # noqa: BLE001
            channel.status = "AUTH_EXPIRED"
            channel.last_error = f"oauth_refresh_failed: {str(exc)[:180]}"
            db.add(channel)
            db.commit()
            send_ops_alert(
                "中转订阅渠道令牌过期",
                f"渠道 {channel.name} OAuth 自动续期失败，已标记 AUTH_EXPIRED 并自动降级到备用渠道。",
                severity="warning",
                dedup_key=f"relay:auth_expired:{channel.id}",
                cooldown_seconds=600,
                metadata={"channel_id": channel.id, "protocol": channel.protocol},
            )
            raise CredentialError(str(exc)) from exc
