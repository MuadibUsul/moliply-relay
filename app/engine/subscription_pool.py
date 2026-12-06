"""Pooled plan-usage subscription accounts (`auth_type == 'subscription_pool'`).

One channel carries many ChatGPT / Claude / Antigravity plan accounts instead of
one channel per account. This module owns the parts that used to be split
between `credentials`, `account_pool` and the admin routes:

* leasing an account for a request (sticky subject, window-aware weighting,
  per-account concurrency slots) so a plan 429 swaps accounts instead of
  surfacing to the caller,
* an egress tier per provider: a dedicated static address for the most
  suspension-sensitive provider, a session-sticky rotating gateway for the
  rest, claimed atomically at bind time and never re-rolled mid-session,
* window bookkeeping (5h / week) and cooldown until the provider's reset,
* per-provider OAuth refresh reusing the vendor CLI clients already trusted by
  `credentials`, under a distributed per-account lock,
* outbound identity headers, egress verification and idle-IP reclaim.

The single-account `*_subscription` channels are untouched: they keep their
credential in `channel.credentials_enc` and never reach this module.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import timedelta
import hashlib
import logging
import random
import re
import time
import uuid
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

import httpx
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.alerts import send_ops_alert
from app.config import settings
from app.crypto import decrypt_text, encrypt_text
from app.engine import credentials
from app.engine.state_store import state_store
from app.models import RelayChannel, RelayPoolProxy, RelaySubscriptionAccount, utcnow

logger = logging.getLogger(__name__)

SUBSCRIPTION_POOL_AUTH = "subscription_pool"
POOL_STATES = frozenset({"ACTIVE", "COOLDOWN", "REAUTH", "BANNED", "DISABLED"})
_IDLE_TRANSIENT_COOLDOWN_SEC = 60
_EGRESS_FAILURE_COOLDOWN_SEC = 120
_REAUTH_BAN_THRESHOLD = 3
# Concurrency slots are Redis ZSET members with an expiry, so a worker that dies
# mid-stream only parks an account for this long. Kept well above a normal
# first-byte wait, and short enough that one crash does not strand a
# single-slot account for minutes.
_SLOT_TTL_SECONDS = 90
_SESSION_SLOT_RE = re.compile(r"\{session\}")
_EGRESS_IP_RE = re.compile(r"^[0-9a-fA-F:.]{3,64}$")

# Egress tiers. Two different questions decide a tier, and they must not be
# conflated:
#
#   * suspension probability -> how strict the traffic shaping is (accounts per
#     address, session length, concurrency)
#   * cost of one suspension   -> how much money the address is worth
#
# Claude and Antigravity both carry high suspension risk, but for opposite
# reasons: Claude resale is tolerated rather than sanctioned, while Antigravity
# is preview-stage and officially unsupported for third-party scheduling. So they
# share tier A's strictness — one account per address, long sessions — but only
# Claude gets paid-for static addresses, because a burned Claude Max account costs
# real money while a burned Antigravity account is replaced from supply.
_EGRESS_TIERS: dict[str, dict[str, Any]] = {
    "anthropic": {"tier": "A", "mode": "static_sticky", "max_accounts": 1, "session_ttl": 0},
    "openai": {"tier": "B", "mode": "rotating_gateway", "max_accounts": 1, "session_ttl": 86_400},
    # Gemini CLI: tolerated, cheap, the one case where address sharing is affordable.
    "gemini": {"tier": "C", "mode": "rotating_gateway", "max_accounts": 3, "session_ttl": 21_600},
}

# Antigravity rides the same vendor grant but is a preview-only client with no
# third-party sanction, so it gets tier A strictness on tier C economics.
_EGRESS_VARIANTS: dict[str, dict[str, Any]] = {
    "antigravity": {"tier": "A-", "mode": "rotating_gateway", "max_accounts": 1, "session_ttl": 86_400},
}


@dataclass
class SubscriptionLease:
    account_id: int
    channel_id: int
    provider: str
    variant: str
    label: str
    secret: str
    project: str
    extra_headers: dict[str, str] = field(default_factory=dict)
    proxy_key: str = "sub-direct"
    proxy_url: str | None = None
    slot_id: str = ""
    was_sticky: bool = False


class PoolUnavailable(RuntimeError):
    """No account could be leased; `retry_after` carries the soonest reset."""

    def __init__(self, message: str, *, retry_after: int | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


# --- provider metadata -------------------------------------------------------

def egress_tier(provider: str, variant: str = "") -> dict[str, Any]:
    """Tier for an account. An explicit variant overrides its provider."""
    key = (variant or "").strip().lower()
    if key in _EGRESS_VARIANTS:
        return _EGRESS_VARIANTS[key]
    return _EGRESS_TIERS.get((provider or "").strip().lower(), _EGRESS_TIERS["openai"])


def _decrypt_safe(enc: str) -> str:
    if not enc:
        return ""
    try:
        return decrypt_text(enc).strip()
    except Exception:  # noqa: BLE001
        return ""


def _subject_of(preferred_credential_id: str) -> int | None:
    """Sticky values are `sub:<account_id>`."""
    if not preferred_credential_id.startswith("sub:"):
        return None
    try:
        return int(preferred_credential_id.split(":", 1)[1])
    except ValueError:
        return None


def _remaining_ratio(acct: RelaySubscriptionAccount) -> float:
    if not acct.window_limit:
        return 1.0
    used = max(0, int(acct.window_used or 0))
    return max(0.0, (acct.window_limit - used) / float(acct.window_limit))


def _weighted_pick(cands: list[RelaySubscriptionAccount], inflight: dict[int, int]) -> RelaySubscriptionAccount:
    weights = [
        max(0.01, (max(1, int(a.weight or 10)) * max(0.02, _remaining_ratio(a)))
            / (inflight.get(a.id, 0) + 1.0))
        for a in cands
    ]
    return random.choices(cands, weights=weights, k=1)[0]


# --- egress ------------------------------------------------------------------

def _with_session(proxy_url: str, session: str) -> str:
    """Apply a gateway session token to a rotating proxy URL.

    A `{session}` placeholder in the URL is substituted. Otherwise the token is
    appended to the basic-auth user (`user_session-<token>`), which is the
    convention every rotating residential gateway supports.
    """
    if not proxy_url or not session:
        return proxy_url
    if _SESSION_SLOT_RE.search(proxy_url):
        return _SESSION_SLOT_RE.sub(quote(session, safe=""), proxy_url)
    parts = urlsplit(proxy_url)
    if not parts.username:
        return proxy_url
    user = f"{quote(parts.username, safe='')}_session-{quote(session, safe='')}"
    netloc = f"{user}:{quote(parts.password, safe='')}@{parts.hostname}"
    if parts.port:
        netloc += f":{parts.port}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


def account_proxy_url(acct: RelaySubscriptionAccount, proxy: RelayPoolProxy | None) -> str | None:
    """Resolve the pinned egress URL for an account (never ambient)."""
    if proxy is None and acct.proxy_id is None:
        return None
    if proxy is not None:
        url = _decrypt_safe(proxy.proxy_url_enc)
        if not url:
            return None
        ttl = int(proxy.session_ttl_seconds or 0)
        if ttl and acct.egress_session:
            return _with_session(url, acct.egress_session)
        return url
    # Proxy row vanished but the id is still set: nothing to dial.
    return None


def _proxy_for(db: Session, acct: RelaySubscriptionAccount) -> RelayPoolProxy | None:
    if acct.proxy_id is None:
        return None
    return db.get(RelayPoolProxy, acct.proxy_id)


def claim_proxy(
    db: Session, provider: str, *, variant: str = "", preferred_id: int | None = None,
) -> RelayPoolProxy | None:
    """Atomically take an egress slot for `provider`.

    Capacity is claimed with a conditional `UPDATE`, so two concurrent imports
    cannot overshoot a node. Returns `None` when the tier is exhausted.
    """
    tier = egress_tier(provider, variant)
    capacity = max(1, int(tier["max_accounts"]))

    query = db.query(RelayPoolProxy).filter(RelayPoolProxy.status == "ACTIVE")
    # Provider-specific nodes first, then untagged ones as a fallback pool.
    tagged = query.filter(RelayPoolProxy.provider == (provider or "").lower()).all()
    spare = [p for p in query.filter(RelayPoolProxy.provider == "").all()]
    ordered = tagged + spare
    if preferred_id:
        head = [p for p in ordered if p.id == preferred_id]
        ordered = head + [p for p in ordered if p.id != preferred_id]

    for proxy in ordered:
        if int(proxy.used or 0) >= int(proxy.max_accounts or capacity):
            continue
        if proxy.provider and proxy.provider != provider:
            continue
        stmt = (
            update(RelayPoolProxy)
            .where(
                RelayPoolProxy.id == proxy.id,
                RelayPoolProxy.status == "ACTIVE",
                RelayPoolProxy.used < RelayPoolProxy.max_accounts,
            )
            .values(used=RelayPoolProxy.used + 1)
        )
        if db.execute(stmt).rowcount:
            db.commit()
            db.refresh(proxy)
            return proxy
        db.rollback()
    return None


def release_proxy(db: Session, acct: RelaySubscriptionAccount) -> None:
    if acct.proxy_id is None:
        return
    db.execute(
        update(RelayPoolProxy)
        .where(RelayPoolProxy.id == acct.proxy_id, RelayPoolProxy.used > 0)
        .values(used=RelayPoolProxy.used - 1)
    )
    db.commit()


_ONLY_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


async def verify_egress(db: Session, acct: RelaySubscriptionAccount, proxy: RelayPoolProxy | None) -> str:
    """Probe the account's own egress and record the public IP it shows.

    Raises `PoolUnavailable` when the probe cannot run. A rotating gateway is
    also re-rolled once if it collides with another live account.
    """
    url = account_proxy_url(acct, proxy)
    endpoint = (settings.proxy_pool_egress_verify_url or "").strip()
    if not endpoint:
        return ""
    attempts = 2 if proxy is not None and int(proxy.session_ttl_seconds or 0) else 1
    last_error = ""
    for attempt in range(attempts):
        try:
            async with httpx.AsyncClient(proxy=url, timeout=10.0, follow_redirects=False, trust_env=False) as client:
                resp = await client.get(endpoint, headers={"Accept": "application/json"})
        except (httpx.HTTPError, ValueError) as exc:
            last_error = type(exc).__name__
            continue
        if resp.status_code >= 400:
            last_error = f"http_{resp.status_code}"
            continue
        text = resp.text.strip()
        if text.startswith("{"):
            try:
                text = str(resp.json().get("ip") or "")
            except (ValueError, AttributeError):
                text = ""
        match = _ONLY_IP_RE.search(text)
        ip = match.group(0) if match else ""
        if not ip or not _EGRESS_IP_RE.fullmatch(ip):
            last_error = "unparsable_egress"
            continue
        if not _egress_in_use(db, acct, ip):
            return ip
        # Collision on a rotating gateway: new session, new address.
        if attempt + 1 < attempts:
            acct.egress_session = uuid.uuid4().hex[:16]
    raise PoolUnavailable(f"egress verify failed: {last_error or 'collision'}")


def _egress_in_use(db: Session, acct: RelaySubscriptionAccount, ip: str) -> bool:
    """True when another live account is already pinned to this address."""
    if not ip or not settings.pool_egress_dedup:
        return False
    hit = (
        db.query(RelaySubscriptionAccount.id)
        .filter(
            RelaySubscriptionAccount.egress_ip == ip,
            RelaySubscriptionAccount.id != (acct.id or 0),
            RelaySubscriptionAccount.status.in_(("ACTIVE", "COOLDOWN")),
        )
        .first()
    )
    return hit is not None


# --- identity headers --------------------------------------------------------

def _default_headers(provider: str, acct: RelaySubscriptionAccount) -> dict[str, str]:
    """Vendor-private headers the plan endpoints insist on.

    These are the CLI's own markers, not caller headers: the ChatGPT plan
    endpoint rejects foreign headers and Claude requires the OAuth beta marker.
    """
    provider = (provider or "").lower()
    if provider == "anthropic":
        return {
            "anthropic-beta": credentials.CLAUDE_SUBSCRIPTION_BETA,
            "anthropic-version": "2023-06-01",
            "user-agent": "claude-cli/2.0.0 (external, cli)",
            "x-app": "cli",
        }
    if provider == "gemini":
        variant = (acct.variant or "cli").lower()
        agent = "antigravity/1.0.0" if variant == "antigravity" else "GeminiCLI/1.0.0"
        return {"x-goog-api-client": f"gl-node/22.0.0 {agent}", "user-agent": agent}
    # Codex CLI markers.
    return {
        "originator": (acct.variant or "codex_cli_rs"),
        "OpenAI-Beta": "responses=experimental",
        "user-agent": "codex_cli_rs/0.20.0",
    }


def _build_headers(acct: RelaySubscriptionAccount) -> dict[str, str]:
    headers = _default_headers(acct.provider, acct)
    if acct.provider == "openai" and acct.subject:
        headers["chatgpt-account-id"] = acct.subject[:64]
    return headers


# --- lease -------------------------------------------------------------------

def _slot_key(account_id: int) -> str:
    return f"sub_acct:{account_id}"


def _lease_from(
    db: Session, acct: RelaySubscriptionAccount, *, slot_id: str, sticky: bool,
) -> SubscriptionLease:
    proxy = _proxy_for(db, acct)
    secret = _decrypt_safe(acct.access_token_enc)
    if not secret:
        raise PoolUnavailable(f"subscription account {acct.id} has no usable token")
    return SubscriptionLease(
        account_id=acct.id,
        channel_id=acct.channel_id,
        provider=acct.provider,
        variant=acct.variant or "",
        label=acct.label or f"#{acct.id}",
        secret=secret,
        project=acct.project or "",
        extra_headers=_build_headers(acct),
        proxy_key=f"sub-acct-proxy:{acct.id}" if acct.proxy_id else f"sub-acct:{acct.id}",
        proxy_url=account_proxy_url(acct, proxy),
        slot_id=slot_id,
        was_sticky=sticky,
    )


def _cooldown_expired(acct: RelaySubscriptionAccount, now) -> bool:
    return acct.cooldown_until is None or acct.cooldown_until <= now


def _window_exhausted(acct: RelaySubscriptionAccount, now) -> bool:
    if not acct.window_limit:
        return False
    reset = acct.window_reset_at
    if reset is not None and reset <= now:
        return False
    return int(acct.window_used or 0) >= acct.window_limit


def _candidates(
    db: Session, channel: RelayChannel, excluded: set[int], now,
) -> tuple[list[RelaySubscriptionAccount], Any]:
    """Healthy leasable accounts, plus the soonest reset among window-blocked ones."""
    rows = (
        db.query(RelaySubscriptionAccount)
        .filter(
            RelaySubscriptionAccount.channel_id == channel.id,
            RelaySubscriptionAccount.status.in_(("ACTIVE", "COOLDOWN")),
        )
        .all()
    )
    usable: list[RelaySubscriptionAccount] = []
    blocked: list[Any] = []
    dirty = False
    for acct in rows:
        if acct.id in excluded:
            continue
        if acct.status == "COOLDOWN":
            if not _cooldown_expired(acct, now):
                blocked.append(acct.cooldown_until)
                continue
            acct.status = "ACTIVE"
            acct.cooldown_until = None
            acct.consecutive_failures = 0
            dirty = True
        if _window_exhausted(acct, now):
            if acct.window_reset_at:
                blocked.append(acct.window_reset_at)
            continue
        usable.append(acct)
    if dirty:
        db.flush()
    return usable, min(blocked, default=None)


def lease(
    db: Session,
    channel: RelayChannel,
    *,
    preferred_credential_id: str = "",
    exclude_account_ids: set[int] | None = None,
) -> SubscriptionLease:
    """Reserve the best healthy account of `channel`, or raise `PoolUnavailable`."""
    excluded = set(exclude_account_ids or ())
    now = utcnow()
    slot_id = uuid.uuid4().hex[:16]
    candidates, soonest_reset = _candidates(db, channel, excluded, now)

    sticky_id = _subject_of(preferred_credential_id)
    if sticky_id is not None:
        for acct in candidates:
            if acct.id != sticky_id:
                continue
            if state_store.acquire_slot(
                _slot_key(acct.id), slot_id,
                max(1, int(acct.max_concurrency or 1)), lease_seconds=_SLOT_TTL_SECONDS,
            ):
                try:
                    lease_obj = _lease_from(db, acct, slot_id=slot_id, sticky=True)
                except PoolUnavailable:
                    state_store.release_slot(_slot_key(acct.id), slot_id)
                    break
                acct.last_used_at = now
                db.commit()
                return lease_obj
            break

    inflight_raw = state_store.count_slots_batch([_slot_key(a.id) for a in candidates])
    inflight = {a.id: inflight_raw.get(_slot_key(a.id), 0) for a in candidates}
    remaining = list(candidates)
    while remaining:
        chosen = _weighted_pick(remaining, inflight)
        remaining.remove(chosen)
        if not state_store.acquire_slot(
            _slot_key(chosen.id), slot_id,
            max(1, int(chosen.max_concurrency or 1)), lease_seconds=_SLOT_TTL_SECONDS,
        ):
            continue
        try:
            lease_obj = _lease_from(db, chosen, slot_id=slot_id, sticky=False)
        except PoolUnavailable:
            state_store.release_slot(_slot_key(chosen.id), slot_id)
            continue
        chosen.last_used_at = now
        db.commit()
        return lease_obj

    if soonest_reset is not None and soonest_reset > now:
        raise PoolUnavailable(
            "subscription pool has no account with window left",
            retry_after=max(1, int((soonest_reset - now).total_seconds())),
        )
    raise PoolUnavailable("subscription pool has no active account")


def release(lease_obj: SubscriptionLease | None) -> None:
    if lease_obj is None:
        return
    state_store.release_slot(_slot_key(lease_obj.account_id), lease_obj.slot_id)


# --- state transitions -------------------------------------------------------

def _set_status(db: Session, account_id: int, values: dict[str, Any], *, only: tuple[str, ...] = ()) -> None:
    stmt = update(RelaySubscriptionAccount).where(RelaySubscriptionAccount.id == account_id)
    if only:
        stmt = stmt.where(RelaySubscriptionAccount.status.in_(only))
    db.execute(stmt.values(**values))
    db.commit()


def _next_window_reset(acct: RelaySubscriptionAccount) -> Any:
    """Provider reset hint, else one full window from now."""
    now = utcnow()
    if acct.window_reset_at and acct.window_reset_at > now:
        return acct.window_reset_at
    return now + timedelta(seconds=max(60, settings.pool_window_default_seconds))


def mark_rate_limited(
    db: Session, account_id: int, *, retry_after_seconds: int | None = None, reason: str = "limit",
) -> None:
    acct = db.get(RelaySubscriptionAccount, account_id)
    if acct is None:
        return
    now = utcnow()
    if retry_after_seconds and retry_after_seconds > 0:
        until = now + timedelta(seconds=max(30, int(retry_after_seconds)))
    else:
        until = _next_window_reset(acct)
    _set_status(
        db, account_id,
        {
            "status": "COOLDOWN",
            "cooldown_until": until,
            "window_reset_at": acct.window_reset_at or until,
            "consecutive_failures": int(acct.consecutive_failures or 0) + 1,
            "ban_reason": (reason or "")[:240],
        },
        only=("ACTIVE", "COOLDOWN"),
    )


def mark_transient(db: Session, account_id: int, *, reason: str = "transient") -> None:
    """Short cooldown for a network error or a bare 5xx."""
    acct = db.get(RelaySubscriptionAccount, account_id)
    if acct is None:
        return
    _set_status(
        db, account_id,
        {
            "status": "COOLDOWN",
            "cooldown_until": utcnow() + timedelta(seconds=_IDLE_TRANSIENT_COOLDOWN_SEC),
            "consecutive_failures": int(acct.consecutive_failures or 0) + 1,
            "ban_reason": (reason or "")[:240],
        },
        only=("ACTIVE", "COOLDOWN"),
    )


def mark_egress_failed(db: Session, account_id: int, *, reason: str = "egress") -> None:
    acct = db.get(RelaySubscriptionAccount, account_id)
    if acct is None:
        return
    _set_status(
        db, account_id,
        {
            "status": "COOLDOWN",
            "cooldown_until": utcnow() + timedelta(seconds=_EGRESS_FAILURE_COOLDOWN_SEC),
            "consecutive_failures": int(acct.consecutive_failures or 0) + 1,
            "ban_reason": (reason or "")[:240],
        },
        only=("ACTIVE", "COOLDOWN"),
    )
    if acct.proxy_id:
        db.execute(
            update(RelayPoolProxy)
            .where(RelayPoolProxy.id == acct.proxy_id)
            .values(last_error=(reason or "")[:240])
        )
        db.commit()


def mark_reauth(db: Session, account_id: int, *, channel_name: str = "", reason: str = "grant_rejected") -> None:
    acct = db.get(RelaySubscriptionAccount, account_id)
    if acct is None:
        return
    failures = int(acct.reauth_failures or 0) + 1
    status = "BANNED" if failures >= _REAUTH_BAN_THRESHOLD else "REAUTH"
    _set_status(
        db, account_id,
        {
            "status": status,
            "cooldown_until": None,
            "reauth_failures": failures,
            "consecutive_failures": 0,
            "ban_reason": (reason or "")[:240],
        },
        only=("ACTIVE", "COOLDOWN", "REAUTH"),
    )
    if status == "BANNED":
        send_ops_alert(
            "订阅号池账号已永久摘除 (BANNED)",
            f"号池渠道 [{channel_name or f'#{acct.channel_id}'}] 账号 `{acct.label or f'#{acct.id}'}` "
            f"连续 {failures} 次授权失败，已移出活跃池。",
            severity="error",
            dedup_key=f"relay:sub_acct_banned:{acct.id}",
            cooldown_seconds=600,
            metadata={"channel_id": acct.channel_id, "account_id": acct.id, "reason": reason},
        )


def mark_active(db: Session, account_id: int) -> None:
    _set_status(
        db, account_id,
        {
            "status": "ACTIVE",
            "cooldown_until": None,
            "consecutive_failures": 0,
            "reauth_failures": 0,
            "ban_reason": "",
            "last_checked_at": utcnow(),
        },
        only=("ACTIVE", "COOLDOWN", "REAUTH"),
    )


def note_usage(db: Session, account_id: int) -> None:
    """Count one served request against the account's windows."""
    now = utcnow()
    acct = db.get(RelaySubscriptionAccount, account_id)
    if acct is None:
        return
    values: dict[str, Any] = {
        "window_used": RelaySubscriptionAccount.window_used + 1,
        "week_used": RelaySubscriptionAccount.week_used + 1,
        "consecutive_failures": 0,
        "last_used_at": now,
    }
    if acct.window_started_at is None:
        values["window_started_at"] = now
    if acct.window_reset_at is None:
        values["window_reset_at"] = now + timedelta(
            seconds=max(60, settings.pool_window_default_seconds)
        )
    if acct.week_reset_at is None:
        values["week_reset_at"] = now + timedelta(
            seconds=max(3600, settings.pool_week_window_seconds)
        )
    db.execute(update(RelaySubscriptionAccount).where(RelaySubscriptionAccount.id == account_id).values(**values))
    db.commit()


def roll_windows(db: Session) -> int:
    """Reset elapsed windows so cooled accounts become leasable again."""
    now = utcnow()
    rolled = 0
    due = (
        db.query(RelaySubscriptionAccount)
        .filter(
            RelaySubscriptionAccount.window_reset_at.isnot(None),
            RelaySubscriptionAccount.window_reset_at <= now,
        )
        .limit(500)
        .all()
    )
    for acct in due:
        acct.window_used = 0
        acct.window_started_at = now
        acct.window_reset_at = now + timedelta(seconds=max(60, settings.pool_window_default_seconds))
        if acct.status == "COOLDOWN" and _cooldown_expired(acct, now):
            acct.status = "ACTIVE"
            acct.cooldown_until = None
            acct.consecutive_failures = 0
        rolled += 1
    weekly = (
        db.query(RelaySubscriptionAccount)
        .filter(
            RelaySubscriptionAccount.week_reset_at.isnot(None),
            RelaySubscriptionAccount.week_reset_at <= now,
        )
        .limit(500)
        .all()
    )
    for acct in weekly:
        acct.week_used = 0
        acct.week_reset_at = now + timedelta(seconds=max(3600, settings.pool_week_window_seconds))
    if due or weekly:
        db.commit()
    return rolled


# --- refresh -----------------------------------------------------------------

def _refresh_call(acct: RelaySubscriptionAccount) -> Any:
    """Return an awaitable performing the provider's refresh grant."""
    creds_payload = {
        "refresh_token": _decrypt_safe(acct.refresh_token_enc),
        "client_id": acct.client_id or credentials.subscription_client_id_for(acct.provider),
    }
    if not creds_payload["refresh_token"]:
        raise credentials.CredentialError("missing refresh token")
    provider = (acct.provider or "").lower()
    if provider == "openai":
        return credentials._refresh_chatgpt_subscription(creds_payload)
    if provider == "anthropic":
        return credentials._refresh_claude_subscription(creds_payload)
    return credentials._refresh_gemini_subscription(creds_payload)


async def refresh(db: Session, account_id: int, *, channel_name: str = "") -> bool:
    """Refresh one account's grant under a distributed lock.

    A rejected grant moves the account to REAUTH (BANNED after repeated
    failures); a transport failure only cools it down.
    """
    acct = db.get(RelaySubscriptionAccount, account_id)
    if acct is None or not acct.refresh_token_enc:
        return False
    lock_key = f"sub_acct_refresh:{account_id}"
    owner = uuid.uuid4().hex
    if not state_store.try_acquire_lock(lock_key, owner, ttl_seconds=30):
        return False
    try:
        proxy = _proxy_for(db, acct)
        proxy_url = account_proxy_url(acct, proxy)
        try:
            payload = await _refresh_call_with_proxy(acct, proxy_url)
            access, expires_in, rotated = payload
        except credentials.CredentialError:
            mark_reauth(db, account_id, channel_name=channel_name, reason="refresh_rejected")
            return False
        except credentials.CredentialRefreshUnavailable as exc:
            mark_transient(db, account_id, reason=f"refresh_unavailable:{type(exc).__name__}")
            return False

        acct.access_token_enc = encrypt_text(access)
        if rotated:
            acct.refresh_token_enc = encrypt_text(rotated)
        acct.token_expires_at = utcnow() + timedelta(seconds=max(60, expires_in))
        acct.status = "ACTIVE"
        acct.cooldown_until = None
        acct.consecutive_failures = 0
        acct.reauth_failures = 0
        acct.ban_reason = ""
        acct.last_checked_at = utcnow()
        db.commit()
        return True
    except Exception as exc:  # noqa: BLE001
        logger.warning("Subscription account %s refresh failed: %s", account_id, exc)
        mark_transient(db, account_id, reason=f"refresh_error:{type(exc).__name__}")
        return False
    finally:
        state_store.release_lock(lock_key, owner)


async def _refresh_call_with_proxy(acct: RelaySubscriptionAccount, proxy_url: str | None) -> tuple[str, int, str | None]:
    """Run the provider grant on the account's own egress and normalise the reply."""
    refresh_token = _decrypt_safe(acct.refresh_token_enc)
    client_id = acct.client_id or credentials.subscription_client_id_for(acct.provider)
    provider = (acct.provider or "").lower()
    if provider == "openai":
        data = await credentials._refresh_chatgpt_subscription(
            {"refresh_token": refresh_token, "client_id": client_id}, proxy_url=proxy_url,
        )
        return credentials._valid_token_response(data, max_ttl=86400 * 30)
    fn = (
        credentials._refresh_claude_subscription
        if provider == "anthropic"
        else credentials._refresh_gemini_subscription
    )
    if provider == "gemini":
        data = await credentials._refresh_gemini_subscription(
            {"refresh_token": refresh_token, "client_id": client_id},
            proxy_url=proxy_url, variant=acct.variant or "",
        )
    else:
        data = await fn({"refresh_token": refresh_token, "client_id": client_id}, proxy_url=proxy_url)
    return credentials._valid_token_response(data)


async def ensure_fresh(db: Session, acct: RelaySubscriptionAccount) -> None:
    """Refresh in place when the access token is about to expire."""
    exp = acct.token_expires_at
    if exp is not None and exp > utcnow() + timedelta(minutes=5):
        return
    if not await refresh(db, acct.id):
        raise PoolUnavailable("subscription token refresh failed")


async def probe(db: Session, acct: RelaySubscriptionAccount, *, channel_name: str = "") -> dict[str, Any]:
    """Cheapest authenticated call per provider, over the account's own egress."""
    t0 = time.monotonic()
    proxy = _proxy_for(db, acct)
    proxy_url = account_proxy_url(acct, proxy)
    headers = {**_build_headers(acct), "Authorization": f"Bearer {_decrypt_safe(acct.access_token_enc)}"}
    base = "https://api.openai.com/v1" if acct.provider == "openai" else (
        "https://api.anthropic.com" if acct.provider == "anthropic" else "https://cloudcode-pa.googleapis.com"
    )
    try:
        async with httpx.AsyncClient(proxy=proxy_url, timeout=10.0, follow_redirects=False, trust_env=False) as client:
            if acct.provider == "gemini":
                resp = await client.post(
                    base + "/v1internal:loadCodeAssist",
                    headers={**headers, "Content-Type": "application/json"},
                    json={"metadata": {"ideType": "GEMINI_CLI", "pluginType": "GEMINI"}},
                )
            elif acct.provider == "openai":
                resp = await client.get(base + "/models", headers=headers)
            else:
                resp = await client.get(base + "/v1/models", headers=headers)
        sc = resp.status_code
    except (httpx.HTTPError, ValueError) as exc:
        latency = int((time.monotonic() - t0) * 1000)
        acct.last_checked_at = utcnow()
        db.commit()
        return {"account_id": acct.id, "ok": False, "status": acct.status,
                "latency_ms": latency, "detail": type(exc).__name__}

    latency = int((time.monotonic() - t0) * 1000)
    if 200 <= sc < 300:
        mark_active(db, acct.id)
        return {"account_id": acct.id, "ok": True, "status": "ACTIVE", "status_code": sc, "latency_ms": latency}
    if sc == 429:
        mark_rate_limited(db, acct.id, reason="probe_http_429")
        return {"account_id": acct.id, "ok": False, "status": "COOLDOWN", "status_code": sc, "latency_ms": latency}
    if sc in {401, 403}:
        if not await refresh(db, acct.id, channel_name=channel_name):
            return {"account_id": acct.id, "ok": False, "status": "REAUTH", "status_code": sc, "latency_ms": latency}
        return {"account_id": acct.id, "ok": True, "status": "ACTIVE", "status_code": sc, "latency_ms": latency}
    acct.last_checked_at = utcnow()
    db.commit()
    return {"account_id": acct.id, "ok": False, "status": acct.status, "status_code": sc, "latency_ms": latency}


# --- admin/statistics --------------------------------------------------------

def channel_stats(db: Session, channel_id: int) -> dict[str, Any]:
    rows = (
        db.execute(
            select(RelaySubscriptionAccount.status, func.count(RelaySubscriptionAccount.id))
            .where(RelaySubscriptionAccount.channel_id == channel_id)
            .group_by(RelaySubscriptionAccount.status)
        )
        .all()
    )
    counts = {str(st): int(cnt) for st, cnt in rows}
    active = counts.get("ACTIVE", 0)
    total = sum(counts.get(s, 0) for s in ("ACTIVE", "COOLDOWN", "REAUTH", "BANNED"))
    return {
        "active": active,
        "cooldown": counts.get("COOLDOWN", 0),
        "reauth": counts.get("REAUTH", 0),
        "banned": counts.get("BANNED", 0),
        "disabled": counts.get("DISABLED", 0),
        "total": total,
        "healthy_ratio": round((active / total) if total else 0.0, 4),
    }


def all_channel_stats(db: Session) -> dict[int, dict[str, Any]]:
    rows = (
        db.execute(
            select(
                RelaySubscriptionAccount.channel_id,
                RelaySubscriptionAccount.status,
                func.count(RelaySubscriptionAccount.id),
            ).group_by(RelaySubscriptionAccount.channel_id, RelaySubscriptionAccount.status)
        )
        .all()
    )
    grouped: dict[int, dict[str, int]] = {}
    for cid, st, cnt in rows:
        grouped.setdefault(int(cid), {})[str(st)] = int(cnt)
    out: dict[int, dict[str, Any]] = {}
    for cid, counts in grouped.items():
        active = counts.get("ACTIVE", 0)
        total = sum(counts.get(s, 0) for s in ("ACTIVE", "COOLDOWN", "REAUTH", "BANNED"))
        out[cid] = {
            "active": active,
            "cooldown": counts.get("COOLDOWN", 0),
            "reauth": counts.get("REAUTH", 0),
            "banned": counts.get("BANNED", 0),
            "disabled": counts.get("DISABLED", 0),
            "total": total,
            "healthy_ratio": round((active / total) if total else 0.0, 4),
        }
    return out


def tier_gap(db: Session, provider: str, wanted: int, *, variant: str = "") -> int:
    """How many more accounts the egress tier could still take."""
    tier = egress_tier(provider, variant)
    capacity = max(1, int(tier["max_accounts"]))
    rows = (
        db.query(RelayPoolProxy)
        .filter(
            RelayPoolProxy.status == "ACTIVE",
            RelayPoolProxy.provider.in_((provider, "")),
        )
        .all()
    )
    free = sum(max(0, min(capacity, int(p.max_accounts or capacity)) - int(p.used or 0)) for p in rows)
    return max(0, wanted - free)


async def patrol(session_factory) -> dict[str, Any]:
    """Window roll, expiring refresh, cooldown recovery and low-watermark alerts."""
    refreshed = probed = 0
    low: list[dict[str, Any]] = []
    with session_factory() as db:
        rolled = roll_windows(db)
        channels = (
            db.query(RelayChannel)
            .filter(RelayChannel.auth_type == SUBSCRIPTION_POOL_AUTH, RelayChannel.status != "DISABLED")
            .all()
        )
        ids = [c.id for c in channels]

    now = utcnow()
    for cid in ids:
        with session_factory() as db:
            ch = db.get(RelayChannel, cid)
            if ch is None:
                continue
            expiring = (
                db.query(RelaySubscriptionAccount)
                .filter(
                    RelaySubscriptionAccount.channel_id == cid,
                    RelaySubscriptionAccount.status == "ACTIVE",
                    RelaySubscriptionAccount.refresh_token_enc != "",
                    RelaySubscriptionAccount.token_expires_at.isnot(None),
                    RelaySubscriptionAccount.token_expires_at <= now + timedelta(minutes=15),
                )
                .all()
            )
            for acct in expiring:
                if await refresh(db, acct.id, channel_name=ch.name):
                    refreshed += 1
            cooled = (
                db.query(RelaySubscriptionAccount)
                .filter(
                    RelaySubscriptionAccount.channel_id == cid,
                    RelaySubscriptionAccount.status == "COOLDOWN",
                    (RelaySubscriptionAccount.cooldown_until.is_(None)
                     | (RelaySubscriptionAccount.cooldown_until <= now)),
                )
                .limit(20)
                .all()
            )
            for acct in cooled:
                await probe(db, acct, channel_name=ch.name)
                probed += 1
            stats = channel_stats(db, cid)
            if stats["total"] and (stats["active"] == 0 or stats["healthy_ratio"] < 0.2):
                low.append({"channel_id": cid, "name": ch.name, **stats})
                send_ops_alert(
                    f"订阅号池 [{ch.name}] 可用账号已耗尽" if stats["active"] == 0
                    else f"订阅号池 [{ch.name}] 水位低于 20%",
                    f"渠道 `{ch.name}` (#{cid}) Active={stats['active']} / Total={stats['total']}，"
                    f"Cooldown={stats['cooldown']}，REAUTH={stats['reauth']}，Banned={stats['banned']}。",
                    severity="error" if stats["active"] == 0 else "warning",
                    dedup_key=f"relay:sub_pool_low:{cid}:{stats['active'] == 0}",
                    cooldown_seconds=600,
                    metadata={"channel_id": cid, **stats},
                )
    return {"rolled_windows": rolled, "refreshed": refreshed, "probed": probed, "low": low}


def reclaim_idle_proxies(db: Session) -> int:
    """Release egress slots of accounts idle past the retention window."""
    days = max(1, int(settings.proxy_idle_reclaim_days or 0))
    cutoff = utcnow() - timedelta(days=days)
    stale = (
        db.query(RelaySubscriptionAccount)
        .filter(
            RelaySubscriptionAccount.proxy_id.isnot(None),
            RelaySubscriptionAccount.status != "ACTIVE",
            (RelaySubscriptionAccount.last_used_at.is_(None))
            | (RelaySubscriptionAccount.last_used_at <= cutoff),
        )
        .limit(200)
        .all()
    )
    released = 0
    for acct in stale:
        release_proxy(db, acct)
        acct.proxy_id = None
        acct.egress_ip = ""
        acct.egress_session = ""
        released += 1
    if released:
        db.commit()
    return released


async def warm_account(session_factory, account_id: int) -> bool:
    """Send one minimal inference turn so the grant and its egress stay warm."""
    with session_factory() as db:
        acct = db.get(RelaySubscriptionAccount, account_id)
        if acct is None:
            return False
        if state_store.count_slots(_slot_key(acct.id)) > 0:
            return False  # a real request owns the account right now
        try:
            await ensure_fresh(db, acct)
        except PoolUnavailable:
            acct.warm_failures = int(acct.warm_failures or 0) + 1
            db.commit()
            return False
        proxy = _proxy_for(db, acct)
        proxy_url = account_proxy_url(acct, proxy)
        headers = {
            **_build_headers(acct),
            "Authorization": f"Bearer {_decrypt_safe(acct.access_token_enc)}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        body: dict[str, Any] = {"max_tokens": 1, "messages": [{"role": "user", "content": "ping"}]}
        if acct.provider == "openai":
            url = "https://api.openai.com/v1/responses"
            body = {"model": "gpt-5", "input": [{"role": "user", "content": "ping"}],
                    "stream": True, "store": False}
        elif acct.provider == "anthropic":
            url = "https://api.anthropic.com/v1/messages"
            body = {"model": "claude-sonnet-5-5", "max_tokens": 1,
                    "messages": [{"role": "user", "content": "ping"}]}
        else:
            url = "https://cloudcode-pa.googleapis.com/v1internal:generateContent"
            body = {"model": "gemini-3.8-flash", "project": acct.project,
                    "request": {"contents": [{"role": "user", "parts": [{"text": "ping"}]}],
                                "generationConfig": {"maxOutputTokens": 1}}}
        try:
            async with httpx.AsyncClient(proxy=proxy_url, timeout=45.0, follow_redirects=False, trust_env=False) as client:
                resp = await client.post(url, headers=headers, json=body)
        except (httpx.HTTPError, ValueError):
            acct.warm_failures = int(acct.warm_failures or 0) + 1
            db.commit()
            return False
        acct.last_warm_at = utcnow()
        if 200 <= resp.status_code < 300:
            acct.warm_failures = 0
            acct.last_checked_at = utcnow()
            db.commit()
            return True
        acct.warm_failures = int(acct.warm_failures or 0) + 1
        db.commit()
        if resp.status_code in {401, 403}:
            await refresh(db, acct.id)
        return False


def warm_candidates(db: Session, limit: int) -> list[int]:
    now = utcnow()
    cutoff = now - timedelta(seconds=max(600, int(settings.warm_interval_seconds or 21_600)))
    rows = (
        db.query(RelaySubscriptionAccount.id)
        .filter(
            RelaySubscriptionAccount.status == "ACTIVE",
            (RelaySubscriptionAccount.last_warm_at.is_(None))
            | (RelaySubscriptionAccount.last_warm_at <= cutoff),
        )
        .order_by(RelaySubscriptionAccount.warm_failures.asc(), RelaySubscriptionAccount.last_warm_at.asc())
        .limit(max(1, limit))
        .all()
    )
    return [r[0] for r in rows]


def fingerprint(label: str, provider: str) -> str:
    return hashlib.sha256(f"{provider}:{label}".encode("utf-8", "ignore")).hexdigest()[:32]
