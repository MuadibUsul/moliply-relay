"""OAuth onboarding helpers for Crowdsourced Shared Pool Providers:

1. OpenAI Codex (ChatGPT Plus / Pro / Team) — OAuth 2.0 Device Code Flow
   (User enables `Device code authorization` in ChatGPT Settings -> Security,
    enters the 8-char code at https://auth.openai.com/codex/device, and our
    backend polls to receive access_token + refresh_token.)
2. Anthropic Claude (Pro / Max / Team) — OAuth 2.0 PKCE Copy-Code Flow
   (User opens the claude.ai authorize URL, approves, and pastes the `code#state`
    grant back into our UI.)
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from typing import Any
from urllib.parse import urlencode

import httpx

from app.config import settings

# OpenAI Codex CLI public OAuth device-code endpoints
CODEX_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
CODEX_DEVICE_USERCODE_URL = "https://auth.openai.com/api/accounts/deviceauth/usercode"
CODEX_DEVICE_TOKEN_URL = "https://auth.openai.com/api/accounts/deviceauth/token"
CODEX_OAUTH_TOKEN_URL = "https://auth.openai.com/oauth/token"
CODEX_VERIFICATION_URL = "https://auth.openai.com/codex/device"
CODEX_REDIRECT_URI = "https://auth.openai.com/deviceauth/callback"

# Anthropic Claude Code public OAuth PKCE endpoints
CLAUDE_DEFAULT_CLIENT_ID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
CLAUDE_AUTH_URL = "https://claude.ai/oauth/authorize"
CLAUDE_TOKEN_URL = "https://console.anthropic.com/v1/oauth/token"
CLAUDE_REDIRECT_URI = "https://console.anthropic.com/oauth/code/callback"
CLAUDE_SCOPES = "org:create_api_key user:profile user:inference"

# In-memory short-lived pending auth attempts (TTL = 15 minutes)
_PENDING_CODEX: dict[str, dict[str, Any]] = {}
_PENDING_CLAUDE: dict[str, dict[str, Any]] = {}
_ATTEMPT_TTL_SEC = 900


def _prune_expired(store: dict[str, dict[str, Any]]) -> None:
    now = time.monotonic()
    stale = [k for k, v in store.items() if now - v.get("created_mono", 0.0) > _ATTEMPT_TTL_SEC]
    for k in stale:
        store.pop(k, None)


def _decode_jwt_payload(tok: str) -> dict[str, Any]:
    parts = (tok or "").split(".")
    if len(parts) < 2:
        return {}
    seg = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(seg.encode("ascii")).decode("utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def _codex_client_id() -> str:
    return (getattr(settings, "chatgpt_subscription_client_id", "") or "").strip() or CODEX_CLIENT_ID


def _claude_client_id() -> str:
    return (getattr(settings, "anthropic_subscription_client_id", "") or "").strip() or CLAUDE_DEFAULT_CLIENT_ID


async def start_codex_device_auth(
    *,
    owner_email: str,
    proxy_id: int | None = None,
    proxy_url: str | None = None,
) -> dict[str, Any]:
    """Request a one-time 8-char Codex device code from OpenAI."""
    _prune_expired(_PENDING_CODEX)
    client_id = _codex_client_id()
    async with httpx.AsyncClient(proxy=proxy_url or None, timeout=15.0, follow_redirects=False) as client:
        resp = await client.post(
            CODEX_DEVICE_USERCODE_URL,
            json={"client_id": client_id},
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
    if resp.status_code != 200:
        raise RuntimeError(f"OpenAI 设备码初始化失败 (HTTP {resp.status_code}): {resp.text[:200]}")
    data = resp.json()
    device_auth_id = str(data.get("device_auth_id") or "").strip()
    user_code = str(data.get("user_code") or "").strip()
    interval = max(3, int(data.get("interval") or 5))
    if not device_auth_id or not user_code:
        raise RuntimeError("OpenAI 返回缺少 device_auth_id 或 user_code")

    session_id = secrets.token_urlsafe(18)
    _PENDING_CODEX[session_id] = {
        "owner_email": owner_email,
        "proxy_id": proxy_id,
        "proxy_url": proxy_url or "",
        "device_auth_id": device_auth_id,
        "user_code": user_code,
        "client_id": client_id,
        "created_mono": time.monotonic(),
    }
    return {
        "session_id": session_id,
        "user_code": user_code,
        "verification_url": CODEX_VERIFICATION_URL,
        "interval": interval,
        "expires_in": _ATTEMPT_TTL_SEC,
    }


async def poll_codex_device_auth(session_id: str, *, owner_email: str) -> dict[str, Any]:
    """Poll OpenAI deviceauth/token; once approved, exchange for access_token & refresh_token."""
    _prune_expired(_PENDING_CODEX)
    st = _PENDING_CODEX.get(session_id)
    if not st or st.get("owner_email") != owner_email:
        return {"status": "expired", "detail": "授权会话已过期，请重新发起"}

    proxy_url = st.get("proxy_url") or None
    async with httpx.AsyncClient(proxy=proxy_url, timeout=15.0, follow_redirects=False) as client:
        resp = await client.post(
            CODEX_DEVICE_TOKEN_URL,
            json={
                "device_auth_id": st["device_auth_id"],
                "user_code": st["user_code"],
            },
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        if resp.status_code in {403, 404}:
            return {"status": "pending"}
        if resp.status_code != 200:
            return {"status": "error", "detail": f"OpenAI 轮询失败 (HTTP {resp.status_code})"}

        auth_data = resp.json()
        auth_code = str(auth_data.get("authorization_code") or "").strip()
        code_verifier = str(auth_data.get("code_verifier") or "").strip()
        if not auth_code:
            return {"status": "pending"}

        tok_resp = await client.post(
            CODEX_OAUTH_TOKEN_URL,
            data={
                "grant_type": "authorization_code",
                "code": auth_code,
                "redirect_uri": CODEX_REDIRECT_URI,
                "client_id": st["client_id"],
                "code_verifier": code_verifier,
            },
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        )
        if tok_resp.status_code != 200:
            return {"status": "error", "detail": f"换取 OpenAI Token 失败 (HTTP {tok_resp.status_code})"}

        tok = tok_resp.json()

    _PENDING_CODEX.pop(session_id, None)
    access_token = str(tok.get("access_token") or "").strip()
    refresh_token = str(tok.get("refresh_token") or "").strip()
    expires_in = int(tok.get("expires_in") or 3600)
    claims = _decode_jwt_payload(str(tok.get("id_token") or access_token))
    acct_email = str(claims.get("email") or "").strip()
    auth_claim = claims.get("https://api.openai.com/auth") or {}
    plan_raw = str(auth_claim.get("chatgpt_plan_type") or "plus").strip().capitalize()
    return {
        "status": "approved",
        "access_token": access_token,
        "refresh_token": refresh_token,
        "expires_in": expires_in,
        "account_email": acct_email,
        "plan_tier": plan_raw or "Plus",
        "proxy_id": st.get("proxy_id"),
        "token_url": CODEX_OAUTH_TOKEN_URL,
    }


async def exchange_codex_refresh_token(refresh_token: str, *, proxy_url: str | None = None) -> dict[str, Any]:
    """Validate and exchange an existing Codex refresh_token for fresh access + refresh tokens."""
    async with httpx.AsyncClient(proxy=proxy_url or None, timeout=15.0, follow_redirects=False) as client:
        resp = await client.post(
            CODEX_OAUTH_TOKEN_URL,
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh_token.strip(),
                "client_id": _codex_client_id(),
            },
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        )
    if resp.status_code != 200:
        raise RuntimeError(f"RefreshToken 无效或已过期 (HTTP {resp.status_code})")
    tok = resp.json()
    access_token = str(tok.get("access_token") or "").strip()
    if not access_token:
        raise RuntimeError("刷新响应缺少 access_token")
    claims = _decode_jwt_payload(str(tok.get("id_token") or access_token))
    auth_claim = claims.get("https://api.openai.com/auth") or {}
    return {
        "access_token": access_token,
        "refresh_token": str(tok.get("refresh_token") or refresh_token).strip(),
        "expires_in": int(tok.get("expires_in") or 3600),
        "account_email": str(claims.get("email") or "").strip(),
        "plan_tier": str(auth_claim.get("chatgpt_plan_type") or "Plus").strip().capitalize(),
        "token_url": CODEX_OAUTH_TOKEN_URL,
    }


def start_claude_oauth_pkce(
    *,
    owner_email: str,
    proxy_id: int | None = None,
    proxy_url: str | None = None,
) -> dict[str, Any]:
    """Create a Claude OAuth 2.0 PKCE authorize link (user pastes `code#state` back)."""
    _prune_expired(_PENDING_CLAUDE)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    state = secrets.token_urlsafe(24)
    client_id = _claude_client_id()
    params = urlencode({
        "code": "true",
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": CLAUDE_REDIRECT_URI,
        "scope": CLAUDE_SCOPES,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": state,
    })
    session_id = secrets.token_urlsafe(18)
    _PENDING_CLAUDE[session_id] = {
        "owner_email": owner_email,
        "proxy_id": proxy_id,
        "proxy_url": proxy_url or "",
        "verifier": verifier,
        "state": state,
        "client_id": client_id,
        "created_mono": time.monotonic(),
    }
    return {
        "session_id": session_id,
        "authorize_url": f"{CLAUDE_AUTH_URL}?{params}",
        "expires_in": _ATTEMPT_TTL_SEC,
    }


async def complete_claude_oauth_pkce(
    session_id: str,
    raw_code: str,
    *,
    owner_email: str,
) -> dict[str, Any]:
    """Exchange a pasted Claude `code#state` grant for access_token & refresh_token."""
    _prune_expired(_PENDING_CLAUDE)
    st = _PENDING_CLAUDE.get(session_id)
    if not st or st.get("owner_email") != owner_email:
        raise RuntimeError("Claude 授权会话已过期，请重新发起")

    cleaned = raw_code.strip()
    if "#" in cleaned:
        code, pasted_state = cleaned.split("#", 1)
    else:
        code, pasted_state = cleaned, st["state"]
    if not code.strip():
        raise RuntimeError("请粘贴完整的授权码（形如 xxxx#xxxx）")

    proxy_url = st.get("proxy_url") or None
    async with httpx.AsyncClient(proxy=proxy_url, timeout=15.0, follow_redirects=False) as client:
        resp = await client.post(
            CLAUDE_TOKEN_URL,
            json={
                "grant_type": "authorization_code",
                "code": code.strip(),
                "state": pasted_state.strip(),
                "client_id": st["client_id"],
                "redirect_uri": CLAUDE_REDIRECT_URI,
                "code_verifier": st["verifier"],
            },
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
    if resp.status_code != 200:
        raise RuntimeError(f"Claude 授权码兑换失败 (HTTP {resp.status_code}): {resp.text[:200]}")

    tok = resp.json()
    _PENDING_CLAUDE.pop(session_id, None)
    access_token = str(tok.get("access_token") or "").strip()
    refresh_token = str(tok.get("refresh_token") or "").strip()
    if not access_token:
        raise RuntimeError("Claude 响应缺少 access_token")
    acct_info = tok.get("account") or {}
    acct_email = str(acct_info.get("email_address") or "").strip()
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "expires_in": int(tok.get("expires_in") or 3600),
        "account_email": acct_email,
        "plan_tier": "Pro",
        "proxy_id": st.get("proxy_id"),
        "token_url": CLAUDE_TOKEN_URL,
    }
