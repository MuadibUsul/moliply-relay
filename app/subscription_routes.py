"""Account linking for plan-usage subscriptions (ChatGPT / Claude / Gemini).

ChatGPT uses a registered OAuth client and redirects back to our callback with a
browser-bound cookie. Claude and Gemini authorize through the vendors' CLI client
ids and show a code the operator pastes back, so nothing needs registering.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import secrets
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import quote, quote_plus, urlencode, urlsplit

import httpx
import jwt
from cryptography.exceptions import InvalidTag
from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import RedirectResponse
from sqlalchemy import case, delete, update
from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from app.auth_routes import require_admin
from app.config import settings
from app.crypto import decrypt_text, encrypt_text
from app.database import get_db
from app.engine import credentials, model_discovery, subscription_accounts, subscription_pool
from app.models import RelayChannel, RelayGroup, RelayPoolProxy, RelaySetting, RelaySubscriptionAccount, utcnow


_ISSUER = "https://auth.openai.com"
_AUTHORIZE = f"{_ISSUER}/api/accounts/authorize"
_TOKEN_URL = f"{_ISSUER}/api/accounts/oauth/token"
_JWKS_URL = f"{_ISSUER}/.well-known/jwks.json"
_RESOURCE = "https://api.openai.com/v1"
_SCOPES = ("openid", "offline_access", "resource.invoke", "chatgpt.tokens.use.direct")
_CALLBACK_PATH = "/api/v1/subscription-oauth/openai/callback"
_STATE_KEY_PREFIX = "siwc-attempt:"
_MANUAL_STATE_PREFIX = "subscription-manual:"
_STATE_LIFETIME = timedelta(minutes=10)
_STATE_VALUE = re.compile(r"[A-Za-z0-9_-]{43}")
_MODEL_SLUG = re.compile(r"[-A-Za-z0-9._:]{1,255}")
_NO_CACHE = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}

_CLAUDE_AUTHORIZE = "https://claude.ai/oauth/authorize"
_CLAUDE_TOKEN = "https://platform.claude.com/v1/oauth/token"
_CLAUDE_PROFILE = "https://api.anthropic.com/api/oauth/profile"
_CLAUDE_SCOPES = "user:profile user:inference user:sessions:claude_code"
_GEMINI_AUTHORIZE = "https://accounts.google.com/o/oauth2/v2/auth"
# Antigravity uses its own client + hosted redirect; the authorize host is the
# same, so the identity hash is separated by a distinct namespace string.
_ANTIGRAVITY_AUTHORIZE = "https://accounts.google.com/o/oauth2/v2/auth#antigravity"
_ANTIGRAVITY_AUTHCODE_REDIRECT = "https://antigravity.google/authcode"
_GEMINI_AUTHCODE_REDIRECT = "https://codeassist.google.com/authcode"
_GEMINI_SCOPES = (
    "https://www.googleapis.com/auth/cloud-platform "
    "https://www.googleapis.com/auth/userinfo.email "
    "https://www.googleapis.com/auth/userinfo.profile"
)
_CODE_ASSIST = "https://cloudcode-pa.googleapis.com/v1internal"
_PROJECT_ID = re.compile(r"[a-z0-9][a-z0-9._-]{2,62}")
_CHANNEL_AUTH = subscription_accounts.PROVIDERS["openai"].auth_type
_POOL_TAG = subscription_accounts.PROVIDERS["openai"].pool_tag

subscription_admin_router = APIRouter(
    prefix="/api/v1/admin/relay/subscription-pool",
    tags=["admin"],
    dependencies=[Depends(require_admin)],
)
subscription_callback_router = APIRouter(tags=["subscription-oauth"])


@dataclass(frozen=True)
class _Partner:
    client_id: str
    method: str
    secret: str = field(repr=False)
    callback: str
    host: str
    group: str


def _openai_partner() -> _Partner | None:
    client_id = settings.chatgpt_subscription_client_id.strip()
    method = settings.chatgpt_subscription_token_auth_method.strip()
    secret = settings.chatgpt_subscription_client_secret
    group = settings.chatgpt_subscription_group_slug.strip().lower()
    base = settings.public_base_url.strip().rstrip("/")
    try:
        url = urlsplit(base)
        host = url.netloc.lower().removesuffix(":443")
        # Validate ports before using the origin as a registered callback.
        url.port  # noqa: B018
    except ValueError:
        return None
    if (
        not re.fullmatch(r"[A-Za-z0-9._~-]{1,256}", client_id)
        or client_id == "dynamic_agent_client"
        or method not in {"none", "client_secret_basic"}
        or (method == "client_secret_basic" and not secret.strip())
        or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,47}", group)
        or url.scheme != "https" or not url.hostname
        or url.username is not None or url.password is not None
        or url.path or url.query or url.fragment
        or any(char.isspace() for char in base)
    ):
        return None
    return _Partner(client_id, method, secret, base + _CALLBACK_PATH, host, group)


_MANUAL_PROVIDERS = {
    provider.key: provider
    for provider in subscription_accounts.PROVIDERS.values()
    if provider.flow == "manual"
}


def _manual_group(provider: subscription_accounts.SubscriptionProvider) -> str:
    return subscription_accounts.configured_group(provider)


def _manual_client_id(provider: subscription_accounts.SubscriptionProvider) -> str:
    return credentials.subscription_client_id(provider)


@subscription_admin_router.get("")
def subscription_pool_status(response: Response, db: Session = Depends(get_db)) -> dict[str, Any]:
    response.headers.update(_NO_CACHE)
    partner = _openai_partner()
    providers: list[dict[str, Any]] = []

    openai: dict[str, Any] = {"provider": "openai", "available": False, "reason": "not_configured"}
    if partner is not None:
        openai.update(callback_url=partner.callback, group_slug=partner.group)
        if db.get(RelayGroup, partner.group) is None:
            openai["reason"] = "group_not_found"
        else:
            openai["available"] = True
            del openai["reason"]
    providers.append(openai)

    for key in ("anthropic", "gemini"):
        provider = _MANUAL_PROVIDERS[key]
        group = _manual_group(provider)
        entry: dict[str, Any] = {"provider": key, "flow": provider.flow, "group_slug": group}
        if not group or not _manual_client_id(provider):
            entry.update(available=False, reason="not_configured")
        elif db.get(RelayGroup, group) is None:
            entry.update(available=False, reason="group_not_found")
        else:
            entry.update(
                available=True,
                authorize_url=_CLAUDE_AUTHORIZE if key == "anthropic" else _GEMINI_AUTHORIZE,
                redirect_uri=_GEMINI_AUTHCODE_REDIRECT if key == "gemini" else None,
            )
        providers.append(entry)
    return {"providers": providers}


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _cookie_name(state: str) -> str:
    return f"__Secure-relay-siwc-{_hash(state)[:32]}"


def _attempt_key(state: str, binding: str) -> str:
    return _STATE_KEY_PREFIX + _hash(f"{state}:{binding}")[:48]


def _canonical_host(request: Request, partner: _Partner) -> bool:
    return request.url.netloc.lower().removesuffix(":443") == partner.host


@subscription_admin_router.post("/openai/start")
def start_chatgpt_subscription(
    request: Request, response: Response, db: Session = Depends(get_db),
) -> dict[str, str]:
    partner = _openai_partner()
    if partner is None or db.get(RelayGroup, partner.group) is None:
        raise HTTPException(status_code=503, detail="subscription OAuth client or group is not configured")
    if not _canonical_host(request, partner):
        raise HTTPException(status_code=409, detail="open the admin panel on the registered callback host")

    state, binding, verifier, nonce = (secrets.token_urlsafe(32) for _ in range(4))
    attempt = {
        "verifier": verifier,
        "nonce": nonce,
        "client_id": partner.client_id,
        "method": partner.method,
        "redirect_uri": partner.callback,
        "group": partner.group,
    }
    db.execute(delete(RelaySetting).where(
        RelaySetting.key.like(f"{_STATE_KEY_PREFIX}%"),
        RelaySetting.updated_at < utcnow() - _STATE_LIFETIME,
    ))
    db.add(RelaySetting(key=_attempt_key(state, binding), value_enc=encrypt_text(json.dumps(attempt))))
    db.commit()

    params = {
        "response_type": "code",
        "client_id": partner.client_id,
        "redirect_uri": partner.callback,
        "scope": " ".join(_SCOPES),
        "resource": _RESOURCE,
        "state": state,
        "nonce": nonce,
        "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("="),
        "code_challenge_method": "S256",
    }
    response.headers.update(_NO_CACHE)
    response.set_cookie(
        _cookie_name(state), binding,
        max_age=int(_STATE_LIFETIME.total_seconds()), path=_CALLBACK_PATH,
        secure=True, httponly=True, samesite="lax",
    )
    return {"authorization_url": f"{_AUTHORIZE}?{urlencode(params)}"}


def _consume_attempt(db: Session, state: str, binding: str) -> dict[str, str] | None:
    # Delete and return in one statement so two callbacks cannot share one code exchange.
    row = db.execute(
        delete(RelaySetting)
        .where(RelaySetting.key == _attempt_key(state, binding))
        .returning(RelaySetting.value_enc, RelaySetting.updated_at)
    ).one_or_none()
    db.commit()
    if row is None or row.updated_at < utcnow() - _STATE_LIFETIME:
        return None
    try:
        attempt = json.loads(decrypt_text(row.value_enc))
    except (InvalidTag, ValueError):
        return None
    return attempt if isinstance(attempt, dict) else None


class _FlowError(Exception):
    pass


def _json_object(response: httpx.Response) -> dict[str, Any]:
    if not response.is_success:
        raise _FlowError("upstream_error")
    value = response.json()
    if not isinstance(value, dict):
        raise _FlowError("upstream_error")
    return value


async def _verify_identity(
    client: httpx.AsyncClient, id_token: str, access_token: str, partner: _Partner, nonce: str,
) -> str:
    try:
        header = jwt.get_unverified_header(id_token)
        kid = header.get("kid")
        if header.get("alg") != "RS256" or not isinstance(kid, str) or not kid:
            raise jwt.InvalidTokenError("unexpected signing header")
        jwks = _json_object(await client.get(_JWKS_URL))
        keys = jwks.get("keys")
        matches = [
            key for key in keys
            if isinstance(key, dict) and key.get("kid") == kid
            and key.get("alg", "RS256") == "RS256" and key.get("use", "sig") == "sig"
        ] if isinstance(keys, list) else []
        if len(matches) != 1:
            raise jwt.InvalidTokenError("missing or ambiguous signing key")
        identity = jwt.decode(
            id_token, key=jwt.PyJWK.from_dict(matches[0], algorithm="RS256").key,
            algorithms=["RS256"], issuer=_ISSUER, audience=partner.client_id, leeway=5,
            options={"require": ["iss", "aud", "exp", "iat", "sub", "nonce"]},
        )
        aud = identity["aud"]
        if ("azp" in identity or (isinstance(aud, list) and len(aud) > 1)) and identity.get("azp") != partner.client_id:
            raise jwt.InvalidTokenError("unexpected authorized party")
        returned_nonce = identity["nonce"]
        if not isinstance(returned_nonce, str) or not secrets.compare_digest(returned_nonce.encode(), nonce.encode()):
            raise jwt.InvalidTokenError("unexpected nonce")
        if not isinstance(identity["sub"], str) or not identity["sub"].strip():
            raise jwt.InvalidTokenError("invalid subject")
        if "at_hash" in identity:
            digest = hashlib.sha256(access_token.encode()).digest()[:16]
            expected_hash = base64.urlsafe_b64encode(digest).decode().rstrip("=")
            provided_hash = identity["at_hash"]
            if not isinstance(provided_hash, str) or not secrets.compare_digest(provided_hash.encode(), expected_hash.encode()):
                raise jwt.InvalidTokenError("unexpected access token hash")
    except (jwt.PyJWTError, ValueError, TypeError, KeyError):
        raise _FlowError("invalid_identity") from None
    # A website client verifies issuer, issued client and subject. An email or
    # a session identifier is neither a stable account nor a workspace identity.
    return _hash(json.dumps([_ISSUER, partner.client_id, identity["sub"]]))


def _read_bearer(value: Any) -> str:
    return value if isinstance(value, str) and re.fullmatch(r"[!-~]{1,65536}", value) else ""


def _visible_models(payload: dict[str, Any], secrets_to_skip: tuple[str, str]) -> list[str]:
    models = payload.get("models")
    if not isinstance(models, list):
        raise _FlowError("upstream_error")
    slugs = []
    for model in models:
        if not isinstance(model, dict) or model.get("visibility") != "list":
            continue
        slug = model.get("slug")
        if isinstance(slug, str) and _MODEL_SLUG.fullmatch(slug) and not any(secret in slug for secret in secrets_to_skip):
            slugs.append(slug)
    if not slugs:
        raise _FlowError("upstream_error")
    return list(dict.fromkeys(slugs))


async def _exchange_code(
    partner: _Partner, attempt: dict[str, str], code: str,
) -> tuple[dict[str, str], datetime, list[str]]:
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": partner.client_id,
        "redirect_uri": partner.callback,
        "code_verifier": attempt["verifier"],
        "resource": _RESOURCE,
    }
    auth = httpx.BasicAuth(quote_plus(partner.client_id), quote_plus(partner.secret)) if partner.method == "client_secret_basic" else None
    async with httpx.AsyncClient(timeout=8, follow_redirects=False, trust_env=False) as client:
        payload = _json_object(await client.post(_TOKEN_URL, data=form, auth=auth, headers={"Accept": "application/json"}))
        scopes = payload.get("scope")
        if not isinstance(scopes, str) or not set(_SCOPES).issubset(scopes.split()):
            raise _FlowError("missing_scope")
        access_token = _read_bearer(payload.get("access_token"))
        refresh_token = _read_bearer(payload.get("refresh_token"))
        token_type = payload.get("token_type")
        ttl = payload.get("expires_in")
        if not access_token or not refresh_token or not isinstance(token_type, str) or token_type.lower() != "bearer":
            raise _FlowError("upstream_error")
        if type(ttl) is not int or ttl <= 0:
            raise _FlowError("upstream_error")
        expires_at = utcnow() + timedelta(seconds=ttl)
        id_token = payload.get("id_token")
        if not isinstance(id_token, str) or not 1 <= len(id_token) <= 65536:
            raise _FlowError("invalid_identity")
        subject = await _verify_identity(client, id_token, access_token, partner, attempt["nonce"])
        models = _visible_models(
            _json_object(await client.get(f"{_RESOURCE}/models", headers={"Authorization": f"Bearer {access_token}"})),
            (access_token, refresh_token),
        )
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "auth_scheme": "bearer",
        "expires_at": expires_at.isoformat(),
        "subscription_subject": subject,
        "client_id": partner.client_id,
    }, expires_at, models


SUBSCRIPTION_MAX_CONCURRENCY = 1
SUBSCRIPTION_RPM_LIMIT = 24
SUBSCRIPTION_STICKY_TTL_SECONDS = 1800


def _save_channel(
    db: Session,
    partner: _Partner,
    credentials_payload: dict[str, str],
    expires_at: datetime,
    models: list[str],
    *,
    proxy_url: str = "",
) -> int | None:
    """Persist a ChatGPT plan grant.

    Returns the account id in pooled mode (the pool channel already exists) and
    the channel id in the legacy mode, so callers only treat it as "the saved
    object". Bothered only by the redirect status code.
    """
    if db.get(RelayGroup, partner.group) is None:
        return None
    if settings.subscription_pool_enabled:
        provider = subscription_accounts.PROVIDERS["openai"]
        grant = _ManualGrant(
            access_token=credentials_payload["access_token"],
            refresh_token=credentials_payload["refresh_token"],
            expires_in=max(60, int((expires_at - utcnow()).total_seconds())),
            scope=str(credentials_payload.get("scope") or ""),
            subject=credentials_payload["subscription_subject"],
            models=models,
        )
        return _save_manual_channel(db, provider, partner.group, grant, proxy_url=proxy_url)
    name = f"ChatGPT subscription {credentials_payload['subscription_subject']}"
    insert = postgres_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
    encrypted = encrypt_text(json.dumps(credentials_payload))
    proxy_enc = encrypt_text(proxy_url.strip()) if proxy_url and proxy_url.strip() else ""
    now = utcnow()
    update_fields: dict[str, Any] = {
        "credentials_enc": encrypted,
        "token_expires_at": expires_at,
        "models_json": models,
        "status": case((RelayChannel.status == "AUTH_EXPIRED", "DISABLED"), else_=RelayChannel.status),
        "last_error": case((RelayChannel.status == "AUTH_EXPIRED", ""), else_=RelayChannel.last_error),
        "updated_at": now,
    }
    if proxy_enc:
        update_fields["proxy_url_enc"] = proxy_enc
    stmt = insert(RelayChannel).values(
        name=name, protocol="openai", auth_type=_CHANNEL_AUTH, group_slug=partner.group,
        base_url=_RESOURCE, pool_tag=_POOL_TAG, credentials_enc=encrypted, proxy_url_enc=proxy_enc,
        token_expires_at=expires_at,
        models_json=models, request_paths_json=["/v1/responses"], allowed_groups_json=[],
        max_concurrency=SUBSCRIPTION_MAX_CONCURRENCY,
        rpm_limit=SUBSCRIPTION_RPM_LIMIT,
        sticky_ttl_seconds=SUBSCRIPTION_STICKY_TTL_SECONDS,
        status="DISABLED", created_at=now, updated_at=now,
    ).on_conflict_do_update(
        index_elements=[RelayChannel.name],
        set_=update_fields,
        where=(RelayChannel.protocol == "openai") & (RelayChannel.auth_type == _CHANNEL_AUTH)
        & (RelayChannel.group_slug == partner.group) & (RelayChannel.base_url == _RESOURCE),
    ).returning(RelayChannel.id)
    channel_id = db.execute(stmt).scalar_one_or_none()
    db.commit()
    if channel_id is not None and models:
        saved_ch = db.get(RelayChannel, channel_id)
        if saved_ch is not None:
            model_discovery.sync_discovered_models_to_plaza(db, channel=saved_ch, model_ids=models)
    return channel_id


def _return_to_admin(status: str, cookie: str = "", channel_id: int | None = None) -> RedirectResponse:
    params: dict[str, str | int] = {"subscription_oauth": status}
    if channel_id is not None:
        params["subscription_channel_id"] = channel_id
    response = RedirectResponse(f"/admin#{urlencode(params)}", status_code=303, headers=_NO_CACHE)
    if cookie:
        response.delete_cookie(cookie, path=_CALLBACK_PATH, secure=True, httponly=True, samesite="lax")
    return response


@subscription_callback_router.get(_CALLBACK_PATH)
async def complete_chatgpt_subscription(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    partner = _openai_partner()
    if partner is None or not _canonical_host(request, partner):
        return _return_to_admin("not_configured")
    query = request.query_params
    state = query.get("state", "")
    if not _STATE_VALUE.fullmatch(state) or len(query.getlist("state")) != 1:
        return _return_to_admin("expired")
    cookie = _cookie_name(state)
    binding = request.cookies.get(cookie, "")
    if not _STATE_VALUE.fullmatch(binding):
        return _return_to_admin("expired")
    attempt = await run_in_threadpool(_consume_attempt, db, state, binding)
    if not attempt or any(
        attempt.get(key) != value for key, value in {
            "client_id": partner.client_id, "redirect_uri": partner.callback,
            "method": partner.method, "group": partner.group,
        }.items()
    ):
        return _return_to_admin("expired", cookie)
    if "error" in query:
        return _return_to_admin("denied" if query["error"] == "access_denied" else "upstream_error", cookie)
    if (
        len(query.getlist("code")) != 1 or not 1 <= len(query.get("code", "")) <= 4096
        or query.get("iss", _ISSUER) != _ISSUER or query.get("client_id", partner.client_id) != partner.client_id
        or any(len(query.getlist(field_name)) > 1 for field_name in ("iss", "client_id"))
    ):
        return _return_to_admin("invalid_identity", cookie)
    try:
        credentials, expires_at, models = await _exchange_code(partner, attempt, query["code"])
    except _FlowError as exc:
        return _return_to_admin(str(exc), cookie)
    except (httpx.HTTPError, ValueError, OverflowError):
        return _return_to_admin("upstream_error", cookie)
    channel_id = await run_in_threadpool(_save_channel, db, partner, credentials, expires_at, models)
    return _return_to_admin("connected" if channel_id is not None else "account_conflict", cookie, channel_id)


# --- Manual authorization-code providers (Claude / Gemini) -------------------
#
# These grant plan usage through the vendors' own CLI OAuth client ids and a
# fixed hosted redirect. The operator pastes the code from the browser back into
# /admin; no callback URL has to be registered.


def _manual_attempt_key(state: str) -> str:
    return f"{_MANUAL_STATE_PREFIX}{_hash(state)[:48]}"


def _save_manual_attempt(db: Session, attempt: dict[str, Any]) -> str:
    state = secrets.token_urlsafe(32)
    db.execute(delete(RelaySetting).where(
        RelaySetting.key.like(f"{_MANUAL_STATE_PREFIX}%"),
        RelaySetting.updated_at < utcnow() - _STATE_LIFETIME,
    ))
    db.add(RelaySetting(key=_manual_attempt_key(state), value_enc=encrypt_text(json.dumps(attempt))))
    db.commit()
    return state


def _consume_manual_attempt(db: Session, state: str) -> dict[str, Any] | None:
    row = db.execute(
        delete(RelaySetting)
        .where(RelaySetting.key == _manual_attempt_key(state))
        .returning(RelaySetting.value_enc, RelaySetting.updated_at)
    ).one_or_none()
    db.commit()
    if row is None or row.updated_at < utcnow() - _STATE_LIFETIME:
        return None
    try:
        attempt = json.loads(decrypt_text(row.value_enc))
    except (InvalidTag, ValueError):
        return None
    return attempt if isinstance(attempt, dict) else None


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).decode().rstrip("=")


def _provider_or_503(key: str) -> subscription_accounts.SubscriptionProvider:
    provider = subscription_accounts.PROVIDERS.get(key)
    if provider is None:
        raise HTTPException(status_code=404, detail="unsupported subscription provider")
    if not _manual_group(provider) or not _manual_client_id(provider):
        raise HTTPException(status_code=503, detail="subscription OAuth client or group is not configured")
    return provider


def _require_group(db: Session, provider: subscription_accounts.SubscriptionProvider) -> str:
    group = _manual_group(provider)
    if db.get(RelayGroup, group) is None:
        raise HTTPException(status_code=503, detail="subscription group is not configured")
    return group


@subscription_admin_router.post("/{provider_key}/start")
def start_manual_subscription(
    provider_key: str, response: Response, db: Session = Depends(get_db),
) -> dict[str, str]:
    provider = _provider_or_503(provider_key)
    group = _require_group(db, provider)
    verifier, challenge = _pkce()
    if provider.key == "anthropic":
        state = secrets.token_urlsafe(32)
        db.add(RelaySetting(key=_manual_attempt_key(state), value_enc=encrypt_text(json.dumps({
            "provider": provider.key, "group": group, "client_id": _manual_client_id(provider),
            "verifier": verifier, "state": state, "redirect_uri": "https://platform.claude.com/oauth/code/callback",
        }))))
        db.execute(delete(RelaySetting).where(
            RelaySetting.key.like(f"{_MANUAL_STATE_PREFIX}%"),
            RelaySetting.updated_at < utcnow() - _STATE_LIFETIME,
        ))
        db.commit()
        query = urlencode({
            "code": "true", "client_id": _manual_client_id(provider), "response_type": "code",
            "redirect_uri": "https://platform.claude.com/oauth/code/callback",
            "scope": _CLAUDE_SCOPES, "code_challenge": challenge, "code_challenge_method": "S256",
            "state": state,
        })
        response.headers.update(_NO_CACHE)
        return {"authorization_url": f"{_CLAUDE_AUTHORIZE}?{query}", "flow": provider.flow}

    state = _save_manual_attempt(db, {
        "provider": provider.key, "group": group, "client_id": _manual_client_id(provider),
        "verifier": verifier, "redirect_uri": _GEMINI_AUTHCODE_REDIRECT,
    })
    query = urlencode({
        "client_id": _manual_client_id(provider), "response_type": "code",
        "redirect_uri": _GEMINI_AUTHCODE_REDIRECT, "scope": _GEMINI_SCOPES,
        "access_type": "offline", "prompt": "consent", "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256",
    })
    response.headers.update(_NO_CACHE)
    return {"authorization_url": f"{_GEMINI_AUTHORIZE}?{query}", "flow": provider.flow}


@dataclass
class _ManualGrant:
    access_token: str
    refresh_token: str
    expires_in: int
    scope: str
    subject: str
    project: str = ""
    models: list[str] = field(default_factory=list)


async def _post_form(url: str, form: dict[str, str], headers: dict[str, str] | None = None) -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False, trust_env=False) as client:
            resp = await client.post(url, data=form, headers=headers or {"Accept": "application/json"})
        payload = resp.json()
    except (httpx.HTTPError, ValueError):
        raise _FlowError("upstream_error") from None
    if not resp.is_success or not isinstance(payload, dict):
        error = payload.get("error") if isinstance(payload, dict) else None
        code = error if isinstance(error, str) else (error or {}).get("code") if isinstance(error, dict) else None
        raise _FlowError("denied" if code in {"invalid_grant", "invalid_client"} else "upstream_error")
    return payload


def _read_token(payload: dict[str, Any]) -> tuple[str, str, int, str]:
    access_token = credentials._bearer(payload.get("access_token"))
    expires_in = payload.get("expires_in")
    if not access_token or type(expires_in) is not int or not 0 < expires_in <= 86400 * 30:
        raise _FlowError("upstream_error")
    refresh_token = credentials._bearer(payload.get("refresh_token"))
    if not refresh_token:
        raise _FlowError("upstream_error")
    return access_token, refresh_token, expires_in, str(payload.get("scope") or "")


async def _claude_grant(attempt: dict[str, Any], code: str, state: str) -> _ManualGrant:
    if state and not secrets.compare_digest(state, attempt["state"]):
        raise _FlowError("invalid_identity")
    payload = await _post_form(_CLAUDE_TOKEN, {
        "grant_type": "authorization_code", "code": code, "state": state,
        "client_id": attempt["client_id"], "code_verifier": attempt["verifier"],
        "redirect_uri": attempt["redirect_uri"],
    }, headers={"Accept": "application/json", "Content-Type": "application/json"})
    access_token, refresh_token, expires_in, scope = _read_token(payload)
    if not {"user:inference", "user:profile"}.issubset(scope.split()):
        raise _FlowError("missing_scope")
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False, trust_env=False) as client:
            profile_resp = await client.get(_CLAUDE_PROFILE, headers={
                "Authorization": f"Bearer {access_token}", "Accept": "application/json",
                "anthropic-beta": credentials.CLAUDE_SUBSCRIPTION_BETA,
            })
        profile = profile_resp.json()
    except (httpx.HTTPError, ValueError):
        raise _FlowError("upstream_error") from None
    if not profile_resp.is_success or not isinstance(profile, dict):
        raise _FlowError("upstream_error")
    account = profile.get("account")
    email = account.get("email") if isinstance(account, dict) else None
    if not isinstance(email, str) or not email.strip():
        raise _FlowError("invalid_identity")
    subject = _hash(json.dumps([_CLAUDE_AUTHORIZE, attempt["client_id"], account.get("uuid") or email]))
    return _ManualGrant(access_token, refresh_token, expires_in, scope, subject)


def _project_id(value: Any) -> str:
    if isinstance(value, dict):
        value = value.get("id") or value.get("name")
    return value if isinstance(value, str) and _PROJECT_ID.fullmatch(value) else ""


async def _gemini_grant(attempt: dict[str, Any], code: str) -> _ManualGrant:
    if not settings.gemini_subscription_client_secret.strip():
        raise _FlowError("not_configured")
    payload = await _post_form(_GEMINI_TOKEN_URL, {
        "grant_type": "authorization_code", "code": code,
        "client_id": attempt["client_id"],
        "client_secret": settings.gemini_subscription_client_secret.strip(),
        "code_verifier": attempt["verifier"], "redirect_uri": attempt["redirect_uri"],
    })
    access_token, refresh_token, expires_in, scope = _read_token(payload)
    if not {"cloud-platform", "userinfo.email"}.issubset(scope.split()):
        raise _FlowError("missing_scope")
    metadata = {"ideType": "GEMINI_CLI", "pluginType": "GEMINI", "platform": "PLATFORM_UNSPECIFIED"}
    headers = {"Authorization": f"Bearer {access_token}", "Accept": "application/json"}
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False, trust_env=False) as client:
            load_resp = await client.post(f"{_CODE_ASSIST}:loadCodeAssist", json={"metadata": metadata}, headers=headers)
            load = load_resp.json() if load_resp.is_success else {}
            project = _project_id(load.get("cloudaicompanionProject")) if isinstance(load, dict) else ""
            if not project:
                # No managed project yet: onboard the account to its allowed tier.
                tiers = load.get("allowedTiers") if isinstance(load, dict) else None
                tier_id = tiers[0].get("id") if isinstance(tiers, list) and tiers and isinstance(tiers[0], dict) else None
                onboard = await client.post(
                    f"{_CODE_ASSIST}:onboardUser",
                    json={"tierId": tier_id, "metadata": metadata}, headers=headers,
                )
                body = onboard.json() if onboard.is_success else {}
                response = body.get("response") if isinstance(body, dict) else None
                project = _project_id(response)
            if not project:
                raise _FlowError("project_unavailable")
            user_resp = await client.get("https://www.googleapis.com/oauth2/v3/userinfo", headers=headers)
            user = user_resp.json() if user_resp.is_success else {}
    except (httpx.HTTPError, ValueError):
        raise _FlowError("upstream_error") from None
    if not isinstance(user, dict) or not isinstance(user.get("sub"), str):
        raise _FlowError("invalid_identity")
    subject = _hash(json.dumps([_GEMINI_AUTHORIZE, attempt["client_id"], user["sub"]]))
    return _ManualGrant(access_token, refresh_token, expires_in, scope, subject, project)


_MANUAL_GRANTS = {"anthropic": _claude_grant, "gemini": _gemini_grant}


def _ensure_pool_channel(
    db: Session, provider: subscription_accounts.SubscriptionProvider, group: str,
) -> int | None:
    """One channel per provider + group carries the whole pool."""
    if db.get(RelayGroup, group) is None:
        return None
    name = f"{provider.label} pool"[:96]
    ch = db.query(RelayChannel).filter_by(name=name, group_slug=group).first()
    if ch is None:
        ch = RelayChannel(
            name=name, protocol=provider.protocol, auth_type=subscription_pool.SUBSCRIPTION_POOL_AUTH,
            group_slug=group, base_url=provider.base_url, pool_tag=provider.pool_tag,
            models_json=["*"], request_paths_json=list(provider.request_paths),
            allowed_groups_json=[], max_concurrency=64, rpm_limit=100_000,
            sticky_ttl_seconds=SUBSCRIPTION_STICKY_TTL_SECONDS, status="ACTIVE",
        )
        db.add(ch)
    else:
        ch.status = "ACTIVE"
    db.commit()
    db.refresh(ch)
    return ch.id


def _bind_proxy(
    db: Session, provider: subscription_accounts.SubscriptionProvider, row_proxy_url: str,
    *, variant: str = "", allow_server_egress: bool = False,
) -> RelayPoolProxy | None:
    """Claim the account's egress slot.

    A dedicated URL wins over the pool. An empty tier is a hard failure so a pool
    is never silently placed on the server IP — unless the caller opts in.
    """
    if row_proxy_url:
        return _dedicated_proxy(db, provider, row_proxy_url)
    node = subscription_pool.claim_proxy(db, provider.key, variant=variant)
    if node is None and not allow_server_egress:
        tier = subscription_pool.egress_tier(provider.key, variant)
        raise _FlowError(f"egress_tier_full:{variant or provider.key}:{tier['tier']}")
    return node


def _dedicated_proxy(
    db: Session, provider: subscription_accounts.SubscriptionProvider, proxy_url: str,
) -> RelayPoolProxy:
    """Wrap an operator-supplied URL in its own single-slot static node."""
    node = RelayPoolProxy(
        name=f"{provider.key}-{uuid.uuid4().hex[:10]}",
        proxy_url_enc=encrypt_text(proxy_url),
        max_accounts=1, provider=provider.key, mode="static_sticky", status="ACTIVE", used=1,
    )
    db.add(node)
    db.commit()
    db.refresh(node)
    return node


def _upsert_pool_account(
    db: Session,
    provider: subscription_accounts.SubscriptionProvider,
    channel_id: int,
    grant: _ManualGrant,
    *,
    proxy: RelayPoolProxy | None,
    egress_ip: str = "",
    variant: str = "",
    activate: bool = True,
) -> int | None:
    """Insert or update one pooled account, keeping its window and egress."""
    acct = (
        db.query(RelaySubscriptionAccount)
        .filter_by(provider=provider.key, subject=grant.subject)
        .first()
    )
    initial_status = "ACTIVE" if activate else "DISABLED"
    eff_variant = variant or ("codex" if provider.key == "openai" else "cli")
    client_id = _manual_client_id(provider)
    if eff_variant == "antigravity":
        client_id = settings.antigravity_subscription_client_id.strip() or client_id
    fields: dict[str, Any] = {
        "channel_id": channel_id,
        "variant": eff_variant,
        "client_id": client_id,
        "access_token_enc": encrypt_text(grant.access_token),
        "refresh_token_enc": encrypt_text(grant.refresh_token),
        "token_expires_at": utcnow() + timedelta(seconds=grant.expires_in),
        "project": grant.project,
        "label": grant.subject[:120],
        "status": initial_status,
        "cooldown_until": None,
        "consecutive_failures": 0,
        "reauth_failures": 0,
        "ban_reason": "",
    }
    if acct is None:
        acct = RelaySubscriptionAccount(
            provider=provider.key, subject=grant.subject, **fields,
        )
        db.add(acct)
        db.flush()
    else:
        for key, value in fields.items():
            setattr(acct, key, value)
    # A re-bound account keeps the address it already has; a new one takes the
    # slot just claimed. Only an explicit change releases the old slot.
    if proxy is not None and acct.proxy_id != proxy.id:
        if acct.proxy_id is not None:
            subscription_pool.release_proxy(db, acct)
        acct.proxy_id = proxy.id
        acct.egress_ip = egress_ip
    db.commit()
    return acct.id


def _save_manual_channel(
    db: Session,
    provider: subscription_accounts.SubscriptionProvider,
    group: str,
    grant: _ManualGrant,
    *,
    proxy_url: str = "",
    activate: bool = False,
    max_concurrency: int = SUBSCRIPTION_MAX_CONCURRENCY,
    sticky_ttl_seconds: int = SUBSCRIPTION_STICKY_TTL_SECONDS,
    custom_label: str = "",
    pooled: bool | None = None,
    variant: str = "",
    allow_server_egress: bool = False,
) -> int | None:
    """Create or update the account.

    Pooled mode (`subscription_pool`) is the default when the feature is on: the
    account is inserted into the provider's pool channel and gets its own egress.
    Otherwise the legacy one-channel-per-account path is kept byte-for-byte.
    """
    use_pool = bool(settings.subscription_pool_enabled) if pooled is None else pooled
    if use_pool:
        channel_id = _ensure_pool_channel(db, provider, group)
        if channel_id is None:
            return None
        existing = (
            db.query(RelaySubscriptionAccount)
            .filter_by(provider=provider.key, subject=grant.subject)
            .first()
        )
        # Re-import must not burn a second egress slot: reuse the pinned one.
        # An operator-supplied URL always replaces it with a fresh static node.
        if proxy_url:
            proxy = _dedicated_proxy(db, provider, proxy_url)
        else:
            proxy = None
            if existing is not None and existing.proxy_id is not None:
                proxy = db.get(RelayPoolProxy, existing.proxy_id)
                if proxy is None:
                    existing.proxy_id = None
            if proxy is None:
                proxy = _bind_proxy(
                    db, provider, "", variant=variant, allow_server_egress=allow_server_egress,
                )
        acct_id = _upsert_pool_account(
            db, provider, channel_id, grant, proxy=proxy, variant=variant,
        )
        if acct_id is not None:
            model_discovery.sync_discovered_models_to_plaza(
                db, channel=db.get(RelayChannel, channel_id), model_ids=list(grant.models or ["*"]),
            )
        return acct_id

    if db.get(RelayGroup, group) is None:
        return None
    suffix = f" ({custom_label.strip()[:24]})" if custom_label and custom_label.strip() else ""
    name = f"{provider.label} {grant.subject[:16]}{suffix}"[:96]
    payload: dict[str, Any] = {
        "provider": provider.key,
        "client_id": _manual_client_id(provider),
        "subscription_subject": grant.subject,
        "access_token": grant.access_token,
        "refresh_token": grant.refresh_token,
        "expires_at": (utcnow() + timedelta(seconds=grant.expires_in)).isoformat(),
        "auth_scheme": "bearer",
        "scope": grant.scope,
    }
    if grant.project:
        payload["project"] = grant.project
    models = grant.models or ["*"]
    insert = postgres_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
    now = utcnow()
    encrypted = encrypt_text(json.dumps(payload))
    proxy_enc = encrypt_text(proxy_url.strip()) if proxy_url and proxy_url.strip() else ""
    initial_status = "ACTIVE" if activate else "DISABLED"
    update_fields: dict[str, Any] = {
        "credentials_enc": encrypted,
        "token_expires_at": utcnow() + timedelta(seconds=grant.expires_in),
        "models_json": models,
        "status": (
            "ACTIVE"
            if activate
            else case((RelayChannel.status == "AUTH_EXPIRED", "DISABLED"), else_=RelayChannel.status)
        ),
        "last_error": (
            ""
            if activate
            else case((RelayChannel.status == "AUTH_EXPIRED", ""), else_=RelayChannel.last_error)
        ),
        "updated_at": now,
    }
    if proxy_enc:
        update_fields["proxy_url_enc"] = proxy_enc
    stmt = insert(RelayChannel).values(
        name=name, protocol=provider.protocol, auth_type=provider.auth_type, group_slug=group,
        base_url=provider.base_url, pool_tag=provider.pool_tag, credentials_enc=encrypted,
        proxy_url_enc=proxy_enc,
        token_expires_at=utcnow() + timedelta(seconds=grant.expires_in),
        models_json=models, request_paths_json=list(provider.request_paths), allowed_groups_json=[],
        max_concurrency=max(1, int(max_concurrency)),
        rpm_limit=SUBSCRIPTION_RPM_LIMIT,
        sticky_ttl_seconds=max(60, int(sticky_ttl_seconds)),
        status=initial_status, created_at=now, updated_at=now,
    ).on_conflict_do_update(
        index_elements=[RelayChannel.name],
        set_=update_fields,
        where=(RelayChannel.protocol == provider.protocol) & (RelayChannel.auth_type == provider.auth_type)
        & (RelayChannel.group_slug == group),
    ).returning(RelayChannel.id)
    channel_id = db.execute(stmt).scalar_one_or_none()
    db.commit()
    if channel_id is not None and models:
        saved_ch = db.get(RelayChannel, channel_id)
        if saved_ch is not None:
            model_discovery.sync_discovered_models_to_plaza(db, channel=saved_ch, model_ids=models)
    return channel_id


def _split_manual_code(provider: str, raw: str) -> tuple[str, str]:
    """Parse the pasted value into (code, state).

    Claude shows `code#state`; Gemini shows only a code. Claude links also carry
    the state we minted, so a mismatched paste is rejected later.
    """
    value = raw.strip()
    if not 1 <= len(value) <= 8192:
        raise _FlowError("invalid_code")
    if provider == "anthropic":
        code, _, state = value.partition("#")
        if not code or not _STATE_VALUE.fullmatch(state):
            raise _FlowError("invalid_code")
        return code, state
    if not re.fullmatch(r"[A-Za-z0-9._/+-]{8,4096}", value):
        raise _FlowError("invalid_code")
    return value, ""



@subscription_admin_router.post("/{provider_key}/complete")
async def complete_manual_subscription(
    provider_key: str,
    payload: dict[str, str] = Body(...),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Exchange a pasted authorization code and attach the account."""
    provider = _provider_or_503(provider_key)
    group = _require_group(db, provider)
    body_state = str(payload.get("state") or "").strip()
    if provider.key != "anthropic" and body_state:
        raise HTTPException(status_code=422, detail="state is not used by this provider")
    try:
        code, pasted_state = _split_manual_code(provider.key, str(payload.get("code") or ""))
    except _FlowError as exc:
        raise HTTPException(status_code=422, detail="invalid_code") from None
    if provider.key == "anthropic":
        if body_state and pasted_state and not secrets.compare_digest(body_state, pasted_state):
            raise HTTPException(status_code=422, detail="authorization state does not match")
        pasted_state = pasted_state or body_state
    attempt = await run_in_threadpool(_consume_manual_attempt, db, pasted_state)
    if not attempt or attempt.get("provider") != provider.key or attempt.get("group") != group:
        raise HTTPException(status_code=409, detail="authorization expired, start again")
    if attempt.get("client_id") != _manual_client_id(provider):
        raise HTTPException(status_code=409, detail="authorization client changed, start again")

    grant_fn = _MANUAL_GRANTS[provider.key]
    try:
        if provider.key == "anthropic":
            grant = await grant_fn(attempt, code, pasted_state)
        else:
            grant = await grant_fn(attempt, code)
    except _FlowError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except (httpx.HTTPError, ValueError, OverflowError):
        raise HTTPException(status_code=502, detail="upstream_error") from None
    proxy_url = str(payload.get("proxy_url") or "").strip()
    channel_id = await run_in_threadpool(_save_manual_channel, db, provider, group, grant, proxy_url=proxy_url)
    if channel_id is None:
        raise HTTPException(status_code=503, detail="subscription group is not configured")
    return {"provider": provider.key, "channel_id": channel_id, "account": grant.subject[:16]}


# --- Batch refresh-token import ---------------------------------------------
#
# Re-authorizing one account at a time does not scale to a pool of hundreds.
# Each line is validated against the provider's own token endpoint, then stored
# through `_save_manual_channel` so imported and browser-bound accounts end up
# identical (same naming, same pause-on-create, same budgets preserved).

_MAX_IMPORT_LINES = 200
_MAX_IMPORT_LINE = 8192


@dataclass
class _ImportRow:
    line: int
    refresh_token: str
    project: str = ""
    proxy_url: str = ""
    variant: str = ""


_VARIANTS = {"antigravity", "cli", "codex"}


def _parse_import_line(raw: str, provider: subscription_accounts.SubscriptionProvider) -> _ImportRow | None:
    """Accept `<token>[|project][|proxy_url]`, optionally prefixed `variant@`.

    The prefix picks the client shape (e.g. `antigravity@<token>|project`), which
    decides both the OAuth client and the account's egress tier.
    """
    value = raw.strip()
    if not value or value.startswith("#"):
        return None
    variant = ""
    head, sep, rest = value.partition("@")
    if sep and head.strip().lower() in _VARIANTS and rest.strip():
        variant = head.strip().lower()
        value = rest.strip()
    parts = value.split("|", 2)
    token = parts[0].strip()
    project = parts[1].strip() if len(parts) >= 2 else ""
    proxy_url = parts[2].strip() if len(parts) >= 3 else ""
    if variant and variant not in _VARIANTS:
        raise _FlowError("invalid_variant")
    if not re.fullmatch(r"[!-~]{4,%d}" % _MAX_IMPORT_LINE, token):
        raise _FlowError("invalid_token")
    if project and (provider.key != "gemini" or not _PROJECT_ID.fullmatch(project)):
        raise _FlowError("invalid_project")
    if proxy_url and not re.match(r"^(https?|socks5h?)://", proxy_url, re.I):
        raise _FlowError("invalid_proxy")
    return _ImportRow(0, token, project, proxy_url, variant)


async def _import_one(provider: subscription_accounts.SubscriptionProvider, row: _ImportRow) -> _ManualGrant:
    """Exchange a stored refresh token for a live grant and identify the account."""
    # The refresh helper compares the stored client id against the configured
    # one, so an import has to carry it explicitly.
    creds: dict[str, Any] = {"refresh_token": row.refresh_token, "client_id": _manual_client_id(provider)}
    px = row.proxy_url or None
    if provider.key == "openai":
        data = await credentials._refresh_chatgpt_subscription(creds, proxy_url=px)
        access_token, expires_in, rotated = credentials._valid_token_response(data, max_ttl=86400 * 30)
        # Hash the stable account id, not the refresh token: the token rotates on
        # every exchange, so hashing it would orphan the account on re-import.
        identity = credentials.chatgpt_subscription_identity(data, row.refresh_token)
        subject = _hash(json.dumps([_ISSUER, _manual_client_id(provider), identity]))
        return _ManualGrant(access_token, rotated or row.refresh_token, expires_in, str(data.get("scope") or ""), subject)

    grant = await (
        credentials._refresh_claude_subscription(creds, proxy_url=px) if provider.key == "anthropic"
        else credentials._refresh_gemini_subscription(creds, proxy_url=px, variant=row.variant)
    )
    access_token, expires_in, rotated = credentials._valid_token_response(grant)
    refresh_token = rotated or row.refresh_token
    if provider.key == "anthropic":
        subject, project = await _claude_subject(access_token, proxy_url=px), ""
    else:
        subject, project = await _gemini_identity(
            access_token, row.project, proxy_url=px, variant=row.variant,
        )
    return _ManualGrant(access_token, refresh_token, expires_in, str(grant.get("scope") or ""), subject, project)


async def _claude_subject(access_token: str, *, proxy_url: str | None = None) -> str:
    try:
        async with httpx.AsyncClient(proxy=proxy_url, timeout=10, follow_redirects=False, trust_env=False) as client:
            resp = await client.get(_CLAUDE_PROFILE, headers={
                "Authorization": f"Bearer {access_token}", "Accept": "application/json",
                "anthropic-beta": credentials.CLAUDE_SUBSCRIPTION_BETA,
            })
        profile = resp.json()
    except (httpx.HTTPError, ValueError):
        raise _FlowError("upstream_error") from None
    account = profile.get("account") if isinstance(profile, dict) else None
    email = account.get("email") if isinstance(account, dict) else None
    if not resp.is_success or not isinstance(email, str) or not email.strip():
        raise _FlowError("invalid_identity")
    return _hash(json.dumps([_CLAUDE_AUTHORIZE, _manual_client_id(subscription_accounts.PROVIDERS["anthropic"]), account.get("uuid") or email]))


async def _gemini_identity(
    access_token: str, project: str, *, proxy_url: str | None = None, variant: str = "",
) -> tuple[str, str]:
    authorize = _ANTIGRAVITY_AUTHORIZE if (variant or "") == "antigravity" else _GEMINI_AUTHORIZE
    if project:
        return _hash(json.dumps([authorize, project])), project
    headers = {"Authorization": f"Bearer {access_token}", "Accept": "application/json"}
    try:
        async with httpx.AsyncClient(proxy=proxy_url, timeout=10, follow_redirects=False, trust_env=False) as client:
            user_resp = await client.get("https://www.googleapis.com/oauth2/v3/userinfo", headers=headers)
            user = user_resp.json() if user_resp.is_success else {}
    except (httpx.HTTPError, ValueError):
        raise _FlowError("upstream_error") from None
    if not isinstance(user, dict) or not isinstance(user.get("sub"), str):
        raise _FlowError("invalid_identity")
    return _hash(json.dumps([authorize, user["sub"]])), ""


@subscription_admin_router.post("/{provider_key}/import")
async def import_subscription_accounts(
    provider_key: str,
    payload: dict[str, Any] = Body(...),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Bulk-attach accounts from pasted refresh tokens, one per line."""
    provider = _provider_or_503(provider_key)
    group = _require_group(db, provider)
    allow_server_egress = bool(payload.get("allow_server_egress"))
    lines = payload.get("lines") or []
    if not isinstance(lines, list) or not lines:
        raise HTTPException(status_code=422, detail="paste at least one refresh token")
    if len(lines) > _MAX_IMPORT_LINES:
        raise HTTPException(status_code=422, detail=f"at most {_MAX_IMPORT_LINES} lines per import")

    rows: list[_ImportRow] = []
    failed: list[dict[str, Any]] = []
    for index, raw in enumerate(lines, start=1):
        try:
            parsed = _parse_import_line(str(raw), provider)
        except _FlowError:
            failed.append({"line": index, "code": "invalid_format"})
            continue
        if parsed is not None:
            parsed.line = index
            rows.append(parsed)

    sem = asyncio.Semaphore(5)

    async def guarded(row: _ImportRow) -> Any:
        async with sem:
            try:
                return await _import_one(provider, row)
            except credentials.CredentialError:
                return _FlowError("reauth_required")
            except _FlowError as exc:
                return exc
            except (httpx.HTTPError, ValueError):
                return _FlowError("upstream_error")

    results = await asyncio.gather(*(guarded(row) for row in rows)) if rows else []

    created = 0

    def persist() -> None:
        nonlocal created
        for row, result in zip(rows, results):
            if isinstance(result, _FlowError):
                failed.append({"line": row.line, "code": result.args[0] if result.args else "upstream_error"})
                continue
            try:
                saved = _save_manual_channel(
                    db, provider, group, result, proxy_url=row.proxy_url, variant=row.variant,
                    allow_server_egress=allow_server_egress,
                )
            except _FlowError as exc:
                failed.append({"line": row.line, "code": str(exc.args[0]) if exc.args else "save_failed"})
                continue
            except Exception as exc:  # noqa: BLE001
                db.rollback()
                failed.append({"line": row.line, "code": f"save_failed:{type(exc).__name__}:{exc}"[:160]})
                continue
            if saved is not None:
                created += 1
            else:
                failed.append({"line": row.line, "code": "save_failed"})

    if rows:
        await run_in_threadpool(persist)
    out: dict[str, Any] = {
        "provider": provider.key,
        "created_count": created,
        "failed": sorted(failed, key=lambda item: item["line"]),
        "pooled": bool(settings.subscription_pool_enabled),
    }
    if settings.subscription_pool_enabled:
        out["egress_gap"] = subscription_pool.tier_gap(db, provider.key, 1)
    return out


def upsert_cce_subscription_channel(
    db: Session,
    *,
    provider_key: str,
    profile_id: str,
    email: str = "",
    access_token: str = "",
    refresh_token: str = "",
    expires_in: int = 3600,
    scope: str = "",
    project: str = "",
    proxy_url: str = "",
    group_slug: str = "",
    activate: bool = True,
    max_concurrency: int = SUBSCRIPTION_MAX_CONCURRENCY,
    sticky_ttl_seconds: int = SUBSCRIPTION_STICKY_TTL_SECONDS,
) -> dict[str, Any]:
    """Idempotently bind a CCE-managed subscription account + its sticky residential proxy into Relay."""
    alias_map = {"claude": "anthropic", "anthropic": "anthropic", "openai": "openai", "chatgpt": "openai", "gemini": "gemini", "google": "gemini"}
    norm_key = alias_map.get((provider_key or "").strip().lower(), "")
    provider = subscription_accounts.PROVIDERS.get(norm_key)
    if provider is None:
        raise HTTPException(status_code=422, detail=f"unsupported subscription provider: {provider_key!r}")
    if not access_token.strip() and not refresh_token.strip():
        raise HTTPException(status_code=422, detail="at least one of access_token or refresh_token is required")
    if proxy_url and not re.match(r"^(https?|socks5h?)://", proxy_url.strip(), re.I):
        raise HTTPException(status_code=422, detail="proxy_url must use http(s):// or socks5(h)://")

    target_group = (group_slug or subscription_accounts.configured_group(provider) or "owner-subscriptions").strip()
    if db.get(RelayGroup, target_group) is None:
        db.add(
            RelayGroup(
                slug=target_group,
                name="Owner subscriptions" if target_group == "owner-subscriptions" else target_group,
                description="CCE self-operated residential subscription account pool",
            )
        )
        db.commit()

    identity_seed = (email.strip().lower() or profile_id.strip().lower())
    subject = _hash(json.dumps(["cce", provider.key, identity_seed]))
    eff_ttl = max(60, min(86400 * 30, int(expires_in or 3600)))
    grant = _ManualGrant(
        access_token=access_token.strip() or refresh_token.strip(),
        refresh_token=refresh_token.strip(),
        expires_in=eff_ttl,
        scope=scope.strip(),
        subject=subject,
        project=project.strip(),
    )
    channel_id = _save_manual_channel(
        db,
        provider,
        target_group,
        grant,
        proxy_url=proxy_url.strip(),
        activate=activate,
        max_concurrency=max_concurrency,
        sticky_ttl_seconds=sticky_ttl_seconds,
        # CCE already owns its own sealed profile + residential egress.
        pooled=False,
        custom_label=profile_id,
    )
    if channel_id is None:
        raise HTTPException(status_code=503, detail="failed to save subscription channel")
    return {
        "ok": True,
        "channel_id": channel_id,
        "provider": provider.key,
        "group_slug": target_group,
        "profile_id": profile_id,
        "status": "ACTIVE" if activate else "DISABLED",
        "proxy_bound": bool(proxy_url.strip()),
        "max_concurrency": max(1, int(max_concurrency)),
        "sticky_ttl_seconds": max(60, int(sticky_ttl_seconds)),
    }
