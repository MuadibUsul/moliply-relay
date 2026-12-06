"""Unified upstream CredentialProvider abstraction.

Supports four upstream authentication modes under one clean interface:
  1. `api_key`     — Commercial API keys (Anthropic / OpenAI / Gemini / Bedrock proxy)
  2. `oauth_token` — Subscription-account OAuth token reverse-proxy with proactive
                     refresh, per-channel async refresh lock (no thundering herd),
                     and automatic `AUTH_EXPIRED` marking + ops alert on refresh failure.
  3. `cce_pool`    — Direct bridge to an idle subscription profile managed by CCE,
                     reusing CCE's sealed credentials and sticky residential egress.
  4. `*_subscription` — Vendor plan usage bound through the vendor CLI OAuth client
                     (ChatGPT / Claude / Gemini). Contract lives in
                     `subscription_accounts`; refresh and quota pausing are shared.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import quote_plus

import httpx
import jwt
from cryptography.exceptions import InvalidTag
from sqlalchemy import case, false, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.sql.dml import Update

from app.engine import subscription_accounts
from app.engine.subscription_accounts import SubscriptionProvider
from app.models import RelayChannel, utcnow
from app.alerts import send_ops_alert
from app.config import settings
from app.crypto import decrypt_text, encrypt_text
from app.engine.state_store import LockStoreUnavailable, state_store

logger = logging.getLogger(__name__)

_REFRESH_LOCKS: dict[int, asyncio.Lock] = {}
_REFRESH_TIMEOUT_SECONDS = 15
_REFRESH_LOCK_TTL_SECONDS = 20
CHATGPT_SUBSCRIPTION_AUTH = "chatgpt_subscription"
# Sent as the OAuth `resource` on every refresh grant.
CHATGPT_SUBSCRIPTION_RESOURCE = "https://api.openai.com/v1"
# The inference endpoint is a *different* host. A CLI-issued grant carries the
# connector scopes, not `api.responses.write`, so `api.openai.com/v1/responses`
# answers 401 "insufficient permissions" while the Codex backend serves the same
# body shape. Kept apart from the resource above on purpose.
CHATGPT_SUBSCRIPTION_ENDPOINT = "https://chatgpt.com/backend-api/codex"
CHATGPT_SUBSCRIPTION_LIMIT = "subscription_sharing_usage_limit_exceeded"
_CHATGPT_SUBSCRIPTION_TOKEN_URL = "https://auth.openai.com/api/accounts/oauth/token"
_CHATGPT_SUBSCRIPTION_REVOKED = frozenset({
    "invalid_grant", "invalid_refresh_token", "token_expired", "refresh_token_expired",
    "refresh_token_invalidated", "refresh_token_reused",
})

CLAUDE_SUBSCRIPTION_TOKEN_URL = "https://platform.claude.com/v1/oauth/token"
CLAUDE_SUBSCRIPTION_BETA = "oauth-2025-04-20"
GEMINI_SUBSCRIPTION_TOKEN_URL = "https://oauth2.googleapis.com/token"
GEMINI_SUBSCRIPTION_REAUTHORIZATION_REQUIRED = "subscription_reauthorization_required"


def _lock_for_channel(channel_id: int) -> asyncio.Lock:
    lock = _REFRESH_LOCKS.get(channel_id)
    if lock is None:
        if len(_REFRESH_LOCKS) >= 1024:
            idle_ids = [cid for cid, lk in _REFRESH_LOCKS.items() if not lk.locked()]
            for cid in idle_ids[:256]:
                _REFRESH_LOCKS.pop(cid, None)
        lock = asyncio.Lock()
        _REFRESH_LOCKS[channel_id] = lock
    return lock


def cleanup_channel_lock(channel_id: int) -> None:
    lk = _REFRESH_LOCKS.get(channel_id)
    if lk is not None and not lk.locked():
        _REFRESH_LOCKS.pop(channel_id, None)


@dataclass
class ResolvedCredential:
    secret: str
    auth_scheme: str  # "x-api-key" | "bearer" | "x-goog-api-key"
    extra_headers: dict[str, str] = field(default_factory=dict)
    proxy_url: str | None = None
    refreshable: bool = False
    managed_provider: str = ""
    credential_id: str = ""
    account_id: str = ""


def _cred_digest(raw: str, prefix: str = "cred") -> str:
    if not raw:
        return ""
    return f"{prefix}:{hashlib.sha256(raw.encode('utf-8', errors='ignore')).hexdigest()[:12]}"


def _extract_sub_keys(creds_meta: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Extract optional sub-key pool entries as `(credential_id, secret, account_id)`."""
    raw_list = creds_meta.get("sub_keys") or creds_meta.get("api_keys")
    if not isinstance(raw_list, list):
        return []
    out: list[tuple[str, str, str]] = []
    for idx, entry in enumerate(raw_list):
        if isinstance(entry, str):
            sec = entry.strip()
            if sec:
                out.append((_cred_digest(sec, "sub"), sec, f"sub-{idx}"))
        elif isinstance(entry, dict):
            if entry.get("enabled") is False or str(entry.get("status") or "").upper() in {"DISABLED", "EXHAUSTED", "COOLDOWN"}:
                continue
            sec = str(entry.get("api_key") or entry.get("secret") or entry.get("key") or "").strip()
            if not sec:
                continue
            cid = str(entry.get("id") or entry.get("credential_id") or "").strip() or _cred_digest(sec, "sub")
            aid = str(entry.get("account_id") or entry.get("label") or cid).strip()
            out.append((cid, sec, aid))
    return out


def channel_credential_identity(channel: RelayChannel) -> tuple[str, str]:
    """Best-effort `(credential_id, account_id)` fingerprint for sticky binding."""
    auth_type = (channel.auth_type or "api_key").strip().lower()
    if channel.credentials_enc:
        try:
            creds = _decrypt_json(channel.credentials_enc)
        except Exception:  # noqa: BLE001
            creds = {}
        acct = str(
            creds.get("subscription_subject")
            or creds.get("account_id")
            or creds.get("email")
            or ""
        ).strip()
        if auth_type == "api_key":
            sub_keys = _extract_sub_keys(creds)
            if sub_keys:
                return sub_keys[0][0], sub_keys[0][2]
        if acct:
            return _cred_digest(f"{channel.id}:{acct}", "acct"), acct
    if channel.api_key_enc:
        return _cred_digest(f"{channel.id}:{channel.api_key_enc}", "key"), f"ch:{channel.id}"
    return f"ch:{channel.id}", f"ch:{channel.id}"


class CredentialError(RuntimeError):
    """Raised when a channel's upstream credential cannot be resolved or refreshed."""


class CredentialRefreshUnavailable(CredentialError):
    """Refresh could not be completed safely and the channel should remain eligible."""


def chatgpt_subscription_group() -> str:
    return subscription_accounts.configured_group(subscription_accounts.PROVIDERS["openai"])


def subscription_group(provider: SubscriptionProvider) -> str:
    return subscription_accounts.configured_group(provider)


def subscription_limit_active(channel: RelayChannel) -> bool:
    """True while a plan-usage pause (quota exhausted) is still in force."""
    provider = subscription_accounts.provider_for_auth(channel.auth_type)
    if provider is None or not provider.limit_error_codes:
        return False
    return channel.last_error in provider.limit_error_codes and (
        channel.cooldown_until is None or channel.cooldown_until > utcnow()
    )


def chatgpt_subscription_limit_active(channel: RelayChannel) -> bool:
    return channel.auth_type == CHATGPT_SUBSCRIPTION_AUTH and subscription_limit_active(channel)


def subscription_reauth_required(channel: RelayChannel) -> bool:
    return channel.status in {"AUTH_EXPIRED", "DISABLED_BANNED"} or not channel.credentials_enc


def _managed_provider(channel: RelayChannel, *, protocol: str | None = None) -> SubscriptionProvider:
    provider = subscription_accounts.provider_for_auth(channel.auth_type)
    if provider is None:
        raise CredentialRefreshUnavailable("Managed subscription provider is unknown")
    group = subscription_group(provider)
    if not group or channel.group_slug != group:
        raise CredentialRefreshUnavailable(f"{provider.label} subscription group is not configured")
    if protocol is not None and channel.protocol != protocol:
        raise CredentialRefreshUnavailable(f"{provider.label} subscription channel has the wrong protocol")
    return provider


def _chatgpt_subscription_record(channel: RelayChannel) -> dict[str, Any]:
    provider = _managed_provider(channel, protocol=provider_protocol(channel))
    if channel.status == "AUTH_EXPIRED":
        raise CredentialError(f"{provider.label} subscription account must be reauthorized")
    try:
        creds = _decrypt_json(channel.credentials_enc)
    except (ValueError, InvalidTag):
        raise CredentialError(f"{provider.label} subscription credential is unreadable") from None
    if (
        creds.get("client_id") != settings.chatgpt_subscription_client_id.strip()
        or not creds.get("subscription_subject")
    ):
        raise CredentialRefreshUnavailable(
            f"{provider.label} subscription account must be reauthorized for this client"
        )
    return creds


def provider_protocol(channel: RelayChannel) -> str:
    provider = subscription_accounts.provider_for_auth(channel.auth_type)
    return provider.protocol if provider is not None else channel.protocol


def _managed_record(channel: RelayChannel, provider: SubscriptionProvider) -> dict[str, Any]:
    if channel.status == "AUTH_EXPIRED":
        raise CredentialError(f"{provider.label} subscription account must be reauthorized")
    try:
        creds = _decrypt_json(channel.credentials_enc)
    except (ValueError, InvalidTag):
        raise CredentialError(f"{provider.label} subscription credential is unreadable") from None
    if not creds.get("subscription_subject"):
        raise CredentialRefreshUnavailable(
            f"{provider.label} subscription account must be reauthorized"
        )
    expected_client = subscription_client_id(provider)
    if expected_client and creds.get("client_id") != expected_client:
        raise CredentialRefreshUnavailable(
            f"{provider.label} subscription account must be reauthorized for this client"
        )
    return creds


def subscription_client_id(provider: SubscriptionProvider) -> str:
    if provider.key == "openai":
        return settings.chatgpt_subscription_client_id.strip()
    if provider.key == "anthropic":
        return settings.anthropic_subscription_client_id.strip()
    return settings.gemini_subscription_client_id.strip()


def subscription_client_id_for(provider_key: str) -> str:
    """Client id for a bare provider key (pool accounts only carry the key)."""
    key = (provider_key or "").strip().lower()
    if key == "openai":
        return settings.chatgpt_subscription_client_id.strip()
    if key == "anthropic":
        return settings.anthropic_subscription_client_id.strip()
    if key in {"gemini", "antigravity"}:
        return settings.gemini_subscription_client_id.strip()
    return ""


def _bearer(value: Any) -> str:
    return value if isinstance(value, str) and re.fullmatch(r"[!-~]{1,65536}", value) else ""


def subscription_project(channel: RelayChannel) -> str:
    """Code Assist requires the discovered managed project on every call."""
    try:
        project = _decrypt_json(channel.credentials_enc).get("project")
    except (ValueError, InvalidTag):
        return ""
    return project if isinstance(project, str) and re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,62}", project) else ""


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
    if auth_type in {"oauth_token", "cce_pool", "gcp_service_account"}:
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


_MANAGED_ACCESS_FIELDS = ("access_token",)


def _managed_headers(provider: SubscriptionProvider, creds: dict[str, Any]) -> dict[str, str]:
    # The ChatGPT plan endpoint accepts only its fixed header set, so stored and
    # caller extras are dropped there. Claude requires the OAuth beta marker and
    # the Messages API version on every request.
    if provider.key == "openai":
        return {}
    extra = {str(k): str(v) for k, v in (creds.get("extra_headers") or {}).items()} if isinstance(creds.get("extra_headers"), dict) else {}
    if provider.key == "anthropic":
        extra.setdefault("anthropic-beta", CLAUDE_SUBSCRIPTION_BETA)
        extra.setdefault("anthropic-version", "2023-06-01")
    return extra


async def resolve_channel_credential(
    db: Session,
    channel: RelayChannel,
    *,
    force_refresh: bool = False,
    rejected_token: str | None = None,
    preferred_credential_id: str = "",
    exclude_credential_ids: set[str] | frozenset[str] | None = None,
) -> ResolvedCredential:
    """Resolve active upstream auth material & sticky egress proxy for a channel."""
    auth_type = (channel.auth_type or "api_key").strip().lower()
    excluded_creds = set(exclude_credential_ids or ())
    if channel.id is not None:
        excluded_creds |= state_store.get_cooled_subkeys(channel.id)
    provider = subscription_accounts.provider_for_auth(auth_type)
    if provider is not None:
        creds = _managed_record(channel, provider)
        access_token = _bearer(creds.get("access_token"))
        refresh_token = _bearer(creds.get("refresh_token"))
        expires_at = channel.token_expires_at or _parse_iso(creds.get("expires_at"))
        if not refresh_token or not expires_at:
            raise CredentialError(f"{provider.label} subscription account must be reauthorized")
        if force_refresh or not access_token or expires_at <= utcnow() + timedelta(minutes=5):
            rejected = (access_token if rejected_token is None else rejected_token) if force_refresh else None
            access_token = await _refresh_token_locked(db, channel, auth_type, rejected_token=rejected)
            creds = _managed_record(channel, provider)
        sub_acct = str(creds.get("subscription_subject") or f"ch:{channel.id}")
        return ResolvedCredential(
            secret=access_token,
            auth_scheme="bearer",
            extra_headers=_managed_headers(provider, creds),
            # Plan accounts are fingerprinted by egress IP, so each one keeps its
            # own sticky proxy exactly like an oauth_token channel.
            proxy_url=_decrypt_proxy(channel),
            refreshable=True,
            managed_provider=provider.key,
            credential_id=_cred_digest(f"{channel.id}:{sub_acct}", "sub"),
            account_id=sub_acct,
        )

    proxy_url = _decrypt_proxy(channel)

    if auth_type == "account_pool":
        from app.engine import account_pool

        lease = account_pool.acquire_pool_account(
            db, channel, preferred_credential_id=preferred_credential_id,
        )
        if lease is None:
            raise CredentialError(f"Channel {channel.id} account_pool has no active accounts")
        account_pool.release_pool_account(lease)
        return lease.credential

    if auth_type == "api_key":
        creds_meta = _decrypt_json(channel.credentials_enc)
        extra_headers = creds_meta.get("extra_headers") if isinstance(creds_meta.get("extra_headers"), dict) else {}
        scheme = _default_scheme(channel.protocol, auth_type)
        if channel.protocol == "anthropic" and channel.base_url.startswith("https://openrouter.ai/"):
            scheme = "bearer"
        sub_keys = _extract_sub_keys(creds_meta)
        if sub_keys:
            chosen_sub = None
            if preferred_credential_id and preferred_credential_id not in excluded_creds:
                chosen_sub = next((item for item in sub_keys if item[0] == preferred_credential_id), None)
            if chosen_sub is None:
                chosen_sub = next((item for item in sub_keys if item[0] not in excluded_creds), None)
            if chosen_sub is not None:
                cid, sec, aid = chosen_sub
                return ResolvedCredential(
                    secret=sec,
                    auth_scheme=scheme,
                    extra_headers={str(k): str(v) for k, v in extra_headers.items()},
                    proxy_url=proxy_url,
                    refreshable=False,
                    credential_id=cid,
                    account_id=aid,
                )
        secret = decrypt_text(channel.api_key_enc).strip() if channel.api_key_enc else ""
        if not secret:
            raise CredentialError(f"channel {channel.name} missing api_key")
        cred_id = _cred_digest(f"{channel.id}:{secret}", "key")
        return ResolvedCredential(
            secret=secret,
            auth_scheme=scheme,
            extra_headers={str(k): str(v) for k, v in extra_headers.items()},
            proxy_url=proxy_url,
            refreshable=False,
            credential_id=cred_id,
            account_id=f"ch:{channel.id}",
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
            rejected = (access_token if rejected_token is None else rejected_token) if force_refresh else None
            access_token = await _refresh_token_locked(db, channel, auth_type, rejected_token=rejected)
            creds = _decrypt_json(channel.credentials_enc)
            refresh_token = str(creds.get("refresh_token") or "").strip()
            token_url = str(creds.get("token_url") or "").strip()
            proxy_url = _decrypt_proxy(channel)

        if not access_token:
            raise CredentialError(f"oauth channel {channel.name} has no valid access_token")

        extra_headers = creds.get("extra_headers") if isinstance(creds.get("extra_headers"), dict) else {}
        scheme = str(creds.get("auth_scheme") or _default_scheme(channel.protocol, auth_type))
        acct_id = str(creds.get("account_id") or creds.get("email") or f"ch:{channel.id}")
        return ResolvedCredential(
            secret=access_token,
            auth_scheme=scheme,
            extra_headers={str(k): str(v) for k, v in extra_headers.items()},
            proxy_url=proxy_url,
            refreshable=bool(refresh_token and token_url),
            credential_id=_cred_digest(f"{channel.id}:{acct_id}", "oauth"),
            account_id=acct_id,
        )

    if auth_type == "gcp_service_account":
        creds = _decrypt_json(channel.credentials_enc)
        access_token = str(creds.get("access_token") or "").strip()
        expires_at = channel.token_expires_at or _parse_iso(creds.get("expires_at"))
        needs_refresh = force_refresh or not access_token or (
            expires_at is None or expires_at <= (utcnow() + timedelta(minutes=5))
        )
        if needs_refresh:
            rejected = (access_token if rejected_token is None else rejected_token) if force_refresh else None
            access_token = await _refresh_token_locked(db, channel, auth_type, rejected_token=rejected)
            creds = _decrypt_json(channel.credentials_enc)
            proxy_url = _decrypt_proxy(channel)
        extra_headers = creds.get("extra_headers") if isinstance(creds.get("extra_headers"), dict) else {}
        acct_id = str(creds.get("client_email") or creds.get("project_id") or f"ch:{channel.id}")
        return ResolvedCredential(
            secret=access_token,
            auth_scheme="bearer",
            extra_headers={str(k): str(v) for k, v in extra_headers.items()},
            proxy_url=proxy_url,
            refreshable=True,
            credential_id=_cred_digest(f"{channel.id}:{acct_id}", "gcp"),
            account_id=acct_id,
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
        acct_id = str(creds.get("account_id") or creds.get("profile_id") or f"ch:{channel.id}")
        return ResolvedCredential(
            secret=access_token,
            auth_scheme="bearer",
            extra_headers={str(k): str(v) for k, v in extra_headers.items()},
            proxy_url=proxy_url,
            refreshable=False,
            credential_id=_cred_digest(f"{channel.id}:{acct_id}", "cce"),
            account_id=acct_id,
        )

    raise CredentialError(f"unsupported auth_type={auth_type}")


def _read_refresh_state(
    db: Session, channel: RelayChannel, auth_type: str, rejected_token: str | None,
) -> tuple[dict[str, Any], str | None]:
    try:
        db.refresh(channel)
    except SQLAlchemyError as exc:
        db.rollback()
        raise CredentialRefreshUnavailable("Credential refresh could not read the channel") from exc
    if (channel.auth_type or "").strip().lower() != auth_type:
        raise CredentialRefreshUnavailable("Channel authentication changed during refresh")
    provider = subscription_accounts.provider_for_auth(auth_type)
    if provider is not None:
        creds = _managed_record(channel, provider)
        token = _bearer(creds.get("access_token"))
    else:
        creds = _decrypt_json(channel.credentials_enc)
        token = str(creds.get("access_token") or "").strip()
    expires_at = channel.token_expires_at or _parse_iso(creds.get("expires_at"))
    min_expiry = utcnow() + timedelta(minutes=5 if rejected_token is None else 0)
    if token and token != rejected_token and expires_at and expires_at > min_expiry:
        return creds, token
    return creds, None

@asynccontextmanager
async def _refresh_guard(
    db: Session, channel: RelayChannel, auth_type: str, rejected_token: str | None,
) -> AsyncIterator[tuple[dict[str, Any], str | None, str | None]]:
    lock_name = f"oauth_refresh:{channel.id}"
    owner_token = uuid.uuid4().hex
    async with _lock_for_channel(channel.id):
        for waits_remaining in range(20, -1, -1):
            creds, fresh_token = _read_refresh_state(db, channel, auth_type, rejected_token)
            if fresh_token:
                yield creds, fresh_token, None
                return
            try:
                if state_store.try_acquire_lock(lock_name, owner_token, ttl_seconds=_REFRESH_LOCK_TTL_SECONDS):
                    break
            except LockStoreUnavailable as exc:
                raise CredentialRefreshUnavailable("Credential refresh lock is unavailable") from exc
            if waits_remaining:
                await asyncio.sleep(0.15)
        else:
            raise CredentialRefreshUnavailable("Credential refresh is already in progress")

        try:
            # Another worker can finish between the first DB read and lock acquisition.
            creds, fresh_token = _read_refresh_state(db, channel, auth_type, rejected_token)
            yield creds, fresh_token, owner_token
        finally:
            state_store.release_lock(lock_name, owner_token)


def _require_refresh_owner(lock_name: str, owner_token: str) -> None:
    try:
        if state_store.owns_lock(lock_name, owner_token):
            return
    except LockStoreUnavailable as exc:
        raise CredentialRefreshUnavailable("Credential refresh lock is unavailable") from exc
    raise CredentialRefreshUnavailable("Credential refresh lease expired")


def _oauth_refresh_form(creds: dict[str, Any]) -> tuple[str, dict[str, str]]:
    token_url = str(creds.get("token_url") or "").strip()
    refresh_token = str(creds.get("refresh_token") or "").strip()
    if not token_url or not refresh_token:
        raise CredentialError("missing token_url or refresh_token")

    form = {"grant_type": "refresh_token", "refresh_token": refresh_token}
    for key in ("client_id", "client_secret"):
        value = str(creds.get(key) or "").strip()
        if value:
            form[key] = value
    return token_url, form


async def _post_token_service(
    provider: SubscriptionProvider, url: str, form: dict[str, str], *,
    auth: httpx.Auth | None = None, proxy_url: str | None = None,
) -> dict[str, Any]:
    """POST a refresh grant and normalise transport/HTTP failures into guard errors.

    The refresh rides the channel's own egress so a plan account is never seen
    from two addresses at once.
    """
    try:
        async with httpx.AsyncClient(
            proxy=proxy_url, timeout=_REFRESH_TIMEOUT_SECONDS, follow_redirects=False, trust_env=False,
        ) as client:
            resp = await asyncio.wait_for(
                client.post(url, data=form, auth=auth), timeout=_REFRESH_TIMEOUT_SECONDS,
            )
        data = resp.json()
    except (httpx.HTTPError, asyncio.TimeoutError, ValueError):
        raise CredentialRefreshUnavailable(f"{provider.label} token service is temporarily unavailable") from None
    if not isinstance(data, dict):
        raise CredentialRefreshUnavailable(f"{provider.label} token service returned an invalid response")
    if resp.status_code != 200:
        error = data.get("error")
        code = error if isinstance(error, str) else (error or {}).get("code") if isinstance(error, dict) else None
        if resp.status_code in {400, 401, 403} and isinstance(code, str) and code in provider.reauth_error_codes:
            raise CredentialError(f"{provider.label} subscription account must be reauthorized")
        if resp.status_code in {400, 401} and isinstance(code, str) and code in {"invalid_grant", "invalid_client"}:
            raise CredentialError(f"{provider.label} subscription account must be reauthorized")
        raise CredentialRefreshUnavailable(f"{provider.label} token service rejected the renewal")
    return data


def _valid_token_response(data: dict[str, Any], *, max_ttl: int = 86400 * 30) -> tuple[str, int, str | None]:
    access_token = _bearer(data.get("access_token"))
    expires_in = data.get("expires_in")
    refresh_token = data.get("refresh_token")
    if (
        not access_token
        or (refresh_token is not None and not _bearer(refresh_token))
        or type(expires_in) is not int or not 0 < expires_in <= max_ttl
    ):
        raise CredentialRefreshUnavailable("Token service returned invalid credentials")
    return access_token, expires_in, (str(refresh_token).strip() if refresh_token else None)


async def _refresh_claude_subscription(creds: dict[str, Any], proxy_url: str | None = None) -> dict[str, Any]:
    provider = subscription_accounts.PROVIDERS["anthropic"]
    refresh_token = _bearer(creds.get("refresh_token"))
    client_id = subscription_client_id(provider)
    if not refresh_token:
        raise CredentialError("Claude subscription account must be reauthorized")
    if not subscription_group(provider) or not client_id:
        raise CredentialRefreshUnavailable("Claude subscription OAuth client is unavailable")
    form = {
        "grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": client_id,
        "scope": str(creds.get("scope") or "user:profile user:inference user:sessions:claude_code"),
    }
    return await _post_token_service(provider, CLAUDE_SUBSCRIPTION_TOKEN_URL, form, proxy_url=proxy_url)


async def _refresh_gemini_subscription(
    creds: dict[str, Any], proxy_url: str | None = None, *, variant: str = "",
) -> dict[str, Any]:
    provider = subscription_accounts.PROVIDERS["gemini"]
    refresh_token = _bearer(creds.get("refresh_token"))
    # Antigravity is a separate preview client, so it must not be refreshed with
    # the Gemini CLI client id.
    antigravity = (variant or "").strip().lower() == "antigravity"
    client_id = (
        settings.antigravity_subscription_client_id.strip() if antigravity
        else subscription_client_id(provider)
    )
    client_secret = (
        settings.antigravity_subscription_client_secret.strip() if antigravity
        else settings.gemini_subscription_client_secret.strip()
    )
    if not refresh_token:
        raise CredentialError("Gemini subscription account must be reauthorized")
    if not subscription_group(provider) or not client_id:
        raise CredentialRefreshUnavailable("Gemini subscription OAuth client is unavailable")
    form = {
        "grant_type": "refresh_token", "refresh_token": refresh_token,
        "client_id": client_id,
    }
    if client_secret:
        form["client_secret"] = client_secret
    return await _post_token_service(provider, GEMINI_SUBSCRIPTION_TOKEN_URL, form, proxy_url=proxy_url)


async def _refresh_chatgpt_subscription(creds: dict[str, Any], proxy_url: str | None = None) -> dict[str, Any]:
    refresh_token = _bearer(creds.get("refresh_token"))
    if not refresh_token:
        raise CredentialError("ChatGPT subscription account must be reauthorized")
    if not chatgpt_subscription_group() or creds.get("client_id") != settings.chatgpt_subscription_client_id.strip():
        raise CredentialRefreshUnavailable("ChatGPT subscription OAuth client is unavailable")
    form = {
        "grant_type": "refresh_token", "refresh_token": refresh_token,
        "resource": CHATGPT_SUBSCRIPTION_RESOURCE, "client_id": creds["client_id"],
    }
    auth = None
    if settings.chatgpt_subscription_token_auth_method.strip() == "client_secret_basic":
        auth = httpx.BasicAuth(quote_plus(creds["client_id"]), quote_plus(settings.chatgpt_subscription_client_secret))
    try:
        async with httpx.AsyncClient(
            proxy=proxy_url, timeout=_REFRESH_TIMEOUT_SECONDS, follow_redirects=False, trust_env=False,
        ) as client:
            resp = await asyncio.wait_for(
                client.post(_CHATGPT_SUBSCRIPTION_TOKEN_URL, data=form, auth=auth), timeout=_REFRESH_TIMEOUT_SECONDS,
            )
        data = resp.json()
    except (httpx.HTTPError, asyncio.TimeoutError, ValueError):
        raise CredentialRefreshUnavailable("ChatGPT subscription token service is temporarily unavailable") from None
    if not isinstance(data, dict):
        raise CredentialRefreshUnavailable("ChatGPT subscription token service returned an invalid response")
    if resp.status_code != 200:
        error = data.get("error")
        if resp.status_code in {400, 401} and isinstance(error, str) and error in _CHATGPT_SUBSCRIPTION_REVOKED:
            raise CredentialError("ChatGPT subscription account must be reauthorized")
        raise CredentialRefreshUnavailable("ChatGPT subscription token service rejected the renewal")
    scope = data.get("scope")
    if scope is not None and isinstance(scope, str):
        scopes = set(scope.split())
        # Two grant families are in the wild: the approved partner client returns
        # `resource.invoke`/`chatgpt.tokens.use.direct`, while a Codex CLI client
        # returns connector scopes. Both serve plan inference, so only a grant with
        # neither family is dead. Measured 2026-12-06: the CLI grant answers 200 on
        # the Codex backend despite carrying no `resource.invoke`.
        if not scopes & {"resource.invoke", "api.connectors.invoke", "chatgpt.tokens.use.direct"}:
            raise CredentialError("ChatGPT subscription grant no longer includes inference")
    token_type = data.get("token_type", "Bearer")
    expires_in = data.get("expires_in")
    if (
        not _bearer(data.get("access_token"))
        or ("refresh_token" in data and not _bearer(data["refresh_token"]))
        or not isinstance(token_type, str) or token_type.lower() != "bearer"
        or type(expires_in) is not int or not 0 < expires_in <= 86400 * 30
    ):
        raise CredentialRefreshUnavailable("ChatGPT subscription token service returned invalid credentials")
    return data


def _id_token_claims(id_token: Any) -> dict[str, Any]:
    """Decode the `chatgpt_account_id` claim without verifying the signature.

    The token came straight from the issuer over TLS, and the value is only used
    as a stable local identity, so verification adds nothing here.
    """
    if not isinstance(id_token, str) or id_token.count(".") != 2:
        return {}
    payload = id_token.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except (ValueError, TypeError):
        return {}
    auth = claims.get("https://api.openai.com/auth")
    return auth if isinstance(auth, dict) else {}


def chatgpt_subscription_identity(token_response: dict[str, Any], fallback: str) -> str:
    """Stable account identity for a plan grant.

    Prefers the account id from the id_token; falls back to a hash of the refresh
    token so an older response shape still yields something deterministic.
    """
    auth = _id_token_claims(token_response.get("id_token"))
    for key in ("chatgpt_account_id", "chatgpt_user_id"):
        value = auth.get(key)
        if isinstance(value, str) and 3 <= len(value) <= 128:
            return value
    return hashlib.sha256(fallback.encode("utf-8", "ignore")).hexdigest()[:32]


def _service_account_refresh_form(creds: dict[str, Any]) -> tuple[str, dict[str, str]]:
    client_email = str(creds.get("client_email") or "").strip()
    private_key = str(creds.get("private_key") or "").replace("\\n", "\n").strip()
    token_uri = str(creds.get("token_uri") or "https://oauth2.googleapis.com/token").strip()
    scope = str(creds.get("scope") or "https://www.googleapis.com/auth/cloud-platform").strip()
    if not client_email or not private_key:
        raise CredentialError("missing service_account client_email or private_key")

    now_ts = int(time.time())
    assertion = jwt.encode(
        {
            "iss": client_email,
            "sub": client_email,
            "aud": token_uri,
            "scope": scope,
            "iat": now_ts,
            "exp": now_ts + 3600,
        },
        private_key,
        algorithm="RS256",
    )
    return token_uri, {"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion}


def _write_refresh_state(db: Session, channel: RelayChannel, statement: Update) -> None:
    try:
        result = db.execute(statement.execution_options(synchronize_session=False))
        if not result.rowcount:
            db.rollback()
            raise CredentialRefreshUnavailable("Channel configuration changed during credential refresh")
        db.commit()
        db.refresh(channel)
    except SQLAlchemyError as exc:
        db.rollback()
        raise CredentialRefreshUnavailable("Credential refresh could not update the channel") from exc


def _managed_invalidated(creds: dict[str, Any]) -> dict[str, Any]:
    """Keep only the fields needed to re-attach the same account in /admin."""
    return {"client_id": creds.get("client_id"), "subscription_subject": creds.get("subscription_subject")}


async def _refresh_managed(
    provider: SubscriptionProvider, creds: dict[str, Any], proxy_url: str | None = None,
) -> tuple[str, int, str | None]:
    if provider.key == "openai":
        data = await _refresh_chatgpt_subscription(creds, proxy_url)
        return _valid_token_response(data, max_ttl=86400 * 30)
    refresh = _refresh_claude_subscription if provider.key == "anthropic" else _refresh_gemini_subscription
    return _valid_token_response(await refresh(creds, proxy_url))


async def _refresh_token_locked(
    db: Session, channel: RelayChannel, auth_type: str, *, rejected_token: str | None = None,
) -> str:
    """Refresh once per channel and store the result only while the lease is owned."""
    lock_name = f"oauth_refresh:{channel.id}"
    gcp = auth_type == "gcp_service_account"
    provider = subscription_accounts.provider_for_auth(auth_type)
    managed = provider is not None
    async with _refresh_guard(db, channel, auth_type, rejected_token) as (creds, fresh_token, owner_token):
        if fresh_token is not None:
            return fresh_token
        assert owner_token is not None

        # An administrator or peer may replace the credential while the provider request is in flight.
        write = update(RelayChannel).where(
            RelayChannel.id == channel.id,
            RelayChannel.auth_type == channel.auth_type,
            RelayChannel.credentials_enc == channel.credentials_enc,
        )
        if managed:
            write = write.where(RelayChannel.status != "AUTH_EXPIRED")
        try:
            _require_refresh_owner(lock_name, owner_token)
            if provider is not None:
                new_access, expires_in, rotated = await _refresh_managed(provider, creds, _decrypt_proxy(channel))
                new_exp = utcnow() + timedelta(seconds=expires_in)
            else:
                token_url, form = _service_account_refresh_form(creds) if gcp else _oauth_refresh_form(creds)
                async with httpx.AsyncClient(proxy=_decrypt_proxy(channel), timeout=_REFRESH_TIMEOUT_SECONDS) as client:
                    resp = await asyncio.wait_for(
                        client.post(token_url, data=form), timeout=_REFRESH_TIMEOUT_SECONDS,
                    )
                if resp.status_code >= 400:
                    kind = "gcp_token_exchange_failed" if gcp else "refresh failed"
                    raise CredentialError(f"{kind} status={resp.status_code}")
                data = resp.json()
                new_access = str(data.get("access_token") or "").strip()
                if not new_access:
                    raise CredentialError("refresh response missing access_token")
                new_exp = utcnow() + timedelta(seconds=max(60, int(data.get("expires_in") or 3600)))
        except CredentialRefreshUnavailable:
            raise
        except Exception as exc:  # noqa: BLE001
            _require_refresh_owner(lock_name, owner_token)
            if provider is not None:
                if not isinstance(exc, CredentialError):
                    raise CredentialRefreshUnavailable(
                        f"{provider.label} subscription renewal could not be completed safely"
                    ) from None
                invalidated = _managed_invalidated(creds)
                _write_refresh_state(db, channel, write.values(
                    status=case((RelayChannel.status.in_(("ACTIVE", "CIRCUIT_OPEN")), "AUTH_EXPIRED"), else_=RelayChannel.status),
                    credentials_enc=encrypt_text(json.dumps(invalidated)), token_expires_at=None,
                    last_error=f"{provider.key}_subscription_reauthorization_required",
                ))
                raise CredentialError(f"{provider.label} subscription account must be reauthorized") from None
            error_prefix = "gcp_auth_failed" if gcp else "oauth_refresh_failed"
            _write_refresh_state(
                db, channel,
                write.where(RelayChannel.status.in_(("ACTIVE", "AUTH_EXPIRED", "CIRCUIT_OPEN")))
                .values(status="AUTH_EXPIRED", last_error=f"{error_prefix}: {str(exc)[:180]}"),
            )
            send_ops_alert(
                "云服务账号令牌刷新失败" if gcp else "上游渠道令牌刷新失败",
                f"渠道 {channel.name} 令牌刷新失败，已标记 AUTH_EXPIRED 并切流备用渠道。",
                severity="warning",
                dedup_key=f"relay:auth_expired:{channel.id}",
                cooldown_seconds=600,
                metadata={"channel_id": channel.id, "protocol": channel.protocol},
            )
            raise CredentialError(str(exc)) from exc

        creds["access_token"] = new_access
        if managed:
            if rotated:
                creds["refresh_token"] = rotated
        elif data.get("refresh_token"):
            creds["refresh_token"] = str(data["refresh_token"]).strip()
        creds["expires_at"] = new_exp.isoformat()
        updated = encrypt_text(json.dumps(creds))
        keep_limit = (
            RelayChannel.last_error.in_(provider.limit_error_codes) if provider is not None and provider.limit_error_codes
            else false()
        )
        _require_refresh_owner(lock_name, owner_token)
        _write_refresh_state(
            db, channel,
            write.values(
                credentials_enc=updated,
                token_expires_at=new_exp,
                status=RelayChannel.status if managed else case((RelayChannel.status == "AUTH_EXPIRED", "ACTIVE"), else_=RelayChannel.status),
                last_error=case(
                    (RelayChannel.status.in_(("ACTIVE", "AUTH_EXPIRED")) & ~keep_limit, ""),
                    else_=RelayChannel.last_error,
                ),
            ),
        )
        return new_access
