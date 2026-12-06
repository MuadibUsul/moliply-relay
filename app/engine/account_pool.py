"""Native Account Pool channel engine (`auth_type == 'account_pool'`).

Integrates multi-account subscription/token pooling directly into `moliply-relay`
as a first-class channel type alongside `api_key` and `oauth_token`:
  - Four-state account lifecycle: ACTIVE / COOLDOWN / REFRESHING / BANNED (+ DISABLED)
  - Sticky session affinity + dynamic weighted scheduling:
        weight * remaining_quota / (inflight + 1)
  - Per-proxy isolated egress HTTP/SOCKS5 client pools (1 Proxy IP : N Accounts)
  - Background proactive OAuth token refresh, cooldown recovery probes, and
    <20% healthy watermark alerts via the platform's unified `app.alerts.send_ops_alert`.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import timedelta
import logging
import random
import time
import uuid
from typing import Any

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.alerts import send_ops_alert
from app.crypto import decrypt_text, encrypt_text
from app.engine import adapters
from app.engine.credentials import ResolvedCredential
from app.engine.state_store import state_store
from app.models import RelayChannel, RelayPoolAccount, RelayPoolProxy, utcnow

logger = logging.getLogger(__name__)

ACCOUNT_POOL_AUTH = "account_pool"
POOL_STATES = frozenset({"ACTIVE", "COOLDOWN", "REFRESHING", "BANNED", "DISABLED"})
_DEFAULT_COOLDOWN_MIN_SEC = 30 * 60
_DEFAULT_COOLDOWN_MAX_SEC = 180 * 60
_PROACTIVE_REFRESH_WINDOW = timedelta(minutes=15)
_LOW_WATERMARK_RATIO = 0.20


@dataclass
class PoolAccountLease:
    account_id: int
    channel_id: int
    label: str
    credential: ResolvedCredential
    slot_id: str
    proxy_key: str
    was_sticky: bool = False


def _default_auth_scheme(protocol: str) -> str:
    p = (protocol or "openai").strip().lower()
    if p == "anthropic":
        return "x-api-key"
    if p == "gemini":
        return "x-goog-api-key"
    return "bearer"


def _decrypt_safe(enc: str) -> str:
    if not enc:
        return ""
    try:
        return decrypt_text(enc).strip()
    except Exception:  # noqa: BLE001
        return ""


def resolve_account_proxy(
    db: Session,
    acct: RelayPoolAccount,
    channel: RelayChannel | None = None,
) -> tuple[str, str | None]:
    """Return `(proxy_pool_key, proxy_url)` for isolated per-proxy HTTP transport pooling."""
    if acct.proxy_id is not None:
        p = db.get(RelayPoolProxy, acct.proxy_id)
        if p is not None and p.status == "ACTIVE" and p.proxy_url_enc:
            url = _decrypt_safe(p.proxy_url_enc)
            if url:
                return f"pool-proxy:{p.id}", url
    if acct.proxy_url_enc:
        url = _decrypt_safe(acct.proxy_url_enc)
        if url:
            return f"pool-acct-proxy:{acct.id}", url
    if channel is not None and channel.proxy_url_enc:
        url = _decrypt_safe(channel.proxy_url_enc)
        if url:
            return f"ch-proxy:{channel.id}", url
    return "pool-direct", None


def _build_credential(
    db: Session,
    channel: RelayChannel,
    acct: RelayPoolAccount,
) -> tuple[ResolvedCredential, str]:
    secret = _decrypt_safe(acct.access_token_enc)
    if not secret:
        raise ValueError(f"Pool account {acct.id} has empty or undecryptable token")
    scheme = (acct.auth_scheme or "").strip().lower() or _default_auth_scheme(channel.protocol)
    proxy_key, proxy_url = resolve_account_proxy(db, acct, channel)
    extra_headers = dict(acct.extra_headers_json or {}) if isinstance(acct.extra_headers_json, dict) else {}
    cred = ResolvedCredential(
        secret=secret,
        auth_scheme=scheme,
        extra_headers=extra_headers,
        proxy_url=proxy_url,
        refreshable=bool(acct.refresh_token_enc and acct.token_url),
        credential_id=f"pool:{acct.id}",
        account_id=acct.label or f"pool-{acct.id}",
    )
    return cred, proxy_key


def _weighted_pick(cands: list[RelayPoolAccount], inflight: dict[int, int]) -> RelayPoolAccount:
    weights: list[float] = []
    for a in cands:
        load = inflight.get(a.id, 0)
        w = (max(1, int(a.weight or 10)) * max(1, int(a.remaining_quota or 100))) / (load + 1.0)
        weights.append(max(0.01, w))
    return random.choices(cands, weights=weights, k=1)[0]


def acquire_pool_account(
    db: Session,
    channel: RelayChannel,
    *,
    preferred_credential_id: str = "",
    exclude_account_ids: set[int] | None = None,
) -> PoolAccountLease | None:
    """Pick the best healthy account inside an `account_pool` channel and reserve a concurrency lease."""
    excluded = exclude_account_ids or set()
    now = utcnow()
    rows = (
        db.query(RelayPoolAccount)
        .filter(
            RelayPoolAccount.channel_id == channel.id,
            RelayPoolAccount.status.in_(["ACTIVE", "COOLDOWN"]),
        )
        .all()
    )

    active: list[RelayPoolAccount] = []
    for a in rows:
        if a.id in excluded:
            continue
        if a.status == "COOLDOWN":
            if a.cooldown_until is not None and a.cooldown_until > now:
                continue
            # Cooldown expired -> lazily re-activate
            a.status = "ACTIVE"
            a.cooldown_until = None
            a.consecutive_failures = 0
            db.flush()
        active.append(a)

    if not active:
        return None

    slot_id = uuid.uuid4().hex[:16]

    # 1. Sticky Session affinity check (`pool:{acct_id}`)
    sticky_id: int | None = None
    if preferred_credential_id.startswith("pool:"):
        try:
            sticky_id = int(preferred_credential_id.split(":", 1)[1])
        except ValueError:
            sticky_id = None

    if sticky_id is not None:
        for a in active:
            if a.id == sticky_id:
                if state_store.acquire_slot(
                    f"pool_acct:{a.id}", slot_id, max(1, int(a.max_concurrency or 4)), lease_seconds=300
                ):
                    try:
                        cred, proxy_key = _build_credential(db, channel, a)
                        a.last_used_at = now
                        db.commit()
                        return PoolAccountLease(
                            account_id=a.id,
                            channel_id=channel.id,
                            label=a.label or f"#{a.id}",
                            credential=cred,
                            slot_id=slot_id,
                            proxy_key=proxy_key,
                            was_sticky=True,
                        )
                    except Exception:  # noqa: BLE001
                        state_store.release_slot(f"pool_acct:{a.id}", slot_id)
                break

    # 2. Dynamic weighted selection across remaining active accounts
    inflight_raw = state_store.count_slots_batch([f"pool_acct:{a.id}" for a in active])
    inflight = {a.id: inflight_raw.get(f"pool_acct:{a.id}", 0) for a in active}
    remaining = list(active)
    while remaining:
        chosen = _weighted_pick(remaining, inflight)
        remaining.remove(chosen)
        if not state_store.acquire_slot(
            f"pool_acct:{chosen.id}", slot_id, max(1, int(chosen.max_concurrency or 4)), lease_seconds=300
        ):
            continue
        try:
            cred, proxy_key = _build_credential(db, channel, chosen)
        except Exception:  # noqa: BLE001
            state_store.release_slot(f"pool_acct:{chosen.id}", slot_id)
            continue
        chosen.last_used_at = now
        db.commit()
        return PoolAccountLease(
            account_id=chosen.id,
            channel_id=channel.id,
            label=chosen.label or f"#{chosen.id}",
            credential=cred,
            slot_id=slot_id,
            proxy_key=proxy_key,
            was_sticky=False,
        )
    return None


def release_pool_account(lease: PoolAccountLease | None) -> None:
    if lease is None:
        return
    state_store.release_slot(f"pool_acct:{lease.account_id}", lease.slot_id)


def transition_account_cooldown(
    db: Session,
    account_id: int,
    *,
    retry_after_seconds: int | None = None,
    reason: str = "http_429",
    short_cooldown: bool = False,
) -> None:
    acct = db.get(RelayPoolAccount, account_id)
    if acct is None:
        return
    if retry_after_seconds is not None and retry_after_seconds > 0:
        ttl = max(30, min(_DEFAULT_COOLDOWN_MAX_SEC, int(retry_after_seconds)))
    elif short_cooldown:
        ttl = 120
    else:
        ttl = random.randint(_DEFAULT_COOLDOWN_MIN_SEC, _DEFAULT_COOLDOWN_MAX_SEC)
    acct.status = "COOLDOWN"
    acct.cooldown_until = utcnow() + timedelta(seconds=ttl)
    acct.consecutive_failures = int(acct.consecutive_failures or 0) + 1
    acct.ban_reason = (reason or "")[:240]
    db.commit()


def transition_account_banned(
    db: Session,
    account_id: int,
    *,
    channel_name: str = "",
    reason: str = "http_401",
) -> None:
    acct = db.get(RelayPoolAccount, account_id)
    if acct is None:
        return
    acct.status = "BANNED"
    acct.cooldown_until = None
    acct.ban_reason = (reason or "")[:240]
    db.commit()
    send_ops_alert(
        "号池账号已永久摘除 (BANNED)",
        f"号池渠道 [{channel_name or f'#{acct.channel_id}'}] 账号 `{acct.label or f'#{acct.id}'}` 触发 `{reason}`，已移出活跃池。",
        severity="error",
        dedup_key=f"relay:pool_acct_banned:{acct.id}",
        cooldown_seconds=600,
        metadata={"channel_id": acct.channel_id, "account_id": acct.id, "reason": reason},
    )


def transition_account_active(db: Session, account_id: int) -> None:
    acct = db.get(RelayPoolAccount, account_id)
    if acct is None:
        return
    acct.status = "ACTIVE"
    acct.cooldown_until = None
    acct.consecutive_failures = 0
    acct.ban_reason = ""
    acct.last_checked_at = utcnow()
    db.commit()


async def refresh_pool_account_token(
    db: Session,
    channel: RelayChannel,
    acct: RelayPoolAccount,
) -> bool:
    """Proactively or reactively refresh an OAuth token for a pool account under a distributed lock."""
    refresh_tok = _decrypt_safe(acct.refresh_token_enc)
    token_url = (acct.token_url or "").strip()
    if not refresh_tok or not token_url:
        return False

    lock_key = f"pool_acct_refresh:{acct.id}"
    owner = uuid.uuid4().hex
    if not state_store.try_acquire_lock(lock_key, owner, ttl_seconds=30):
        return False

    try:
        acct.status = "REFRESHING"
        db.commit()
        _, proxy_url = resolve_account_proxy(db, acct, channel)
        async with httpx.AsyncClient(proxy=proxy_url, timeout=15.0, follow_redirects=False) as client:
            resp = await client.post(
                token_url,
                data={"grant_type": "refresh_token", "refresh_token": refresh_tok},
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
        if resp.status_code in {401, 403}:
            transition_account_banned(db, acct.id, channel_name=channel.name, reason=f"refresh_http_{resp.status_code}")
            return False
        if resp.status_code != 200:
            transition_account_active(db, acct.id)
            return False
        data = resp.json()
        new_access = str(data.get("access_token") or "").strip()
        if not new_access:
            transition_account_active(db, acct.id)
            return False
        new_refresh = str(data.get("refresh_token") or "").strip()
        expires_in = int(data.get("expires_in") or 3600)
        acct.access_token_enc = encrypt_text(new_access)
        if new_refresh:
            acct.refresh_token_enc = encrypt_text(new_refresh)
        acct.token_expires_at = utcnow() + timedelta(seconds=max(60, expires_in))
        acct.status = "ACTIVE"
        acct.consecutive_failures = 0
        acct.ban_reason = ""
        db.commit()
        return True
    except Exception as exc:  # noqa: BLE001
        logger.warning("Pool account %s token refresh failed: %s", acct.id, exc)
        transition_account_active(db, acct.id)
        return False
    finally:
        state_store.release_lock(lock_key, owner)


async def probe_pool_account(
    db: Session,
    channel: RelayChannel,
    acct: RelayPoolAccount,
) -> dict[str, Any]:
    """Probe a single pool account via its isolated egress proxy and update its state."""
    t0 = time.monotonic()
    try:
        cred, _ = _build_credential(db, channel, acct)
    except ValueError as exc:
        transition_account_banned(db, acct.id, channel_name=channel.name, reason="empty_token")
        return {"account_id": acct.id, "ok": False, "status": "BANNED", "detail": str(exc)}

    probe_path = "/v1/models" if channel.protocol in {"openai", "anthropic"} else "/v1beta/models"
    base = channel.base_url.rstrip("/")
    if base.endswith("/v1") and probe_path.startswith("/v1/"):
        probe_path = probe_path[3:]
    elif base.endswith("/v1beta") and probe_path.startswith("/v1beta/"):
        probe_path = probe_path[7:]

    headers = adapters.build_upstream_headers({"Accept": "application/json"}, cred)
    if channel.protocol == "anthropic":
        headers.setdefault("anthropic-version", "2023-06-01")

    try:
        async with httpx.AsyncClient(proxy=cred.proxy_url, timeout=10.0, follow_redirects=False) as client:
            resp = await client.get(base + probe_path, headers=headers)
        sc = resp.status_code
    except (httpx.HTTPError, ValueError) as exc:
        latency_ms = int((time.monotonic() - t0) * 1000)
        acct.last_checked_at = utcnow()
        db.commit()
        return {"account_id": acct.id, "ok": False, "status": acct.status, "latency_ms": latency_ms, "detail": type(exc).__name__}

    latency_ms = int((time.monotonic() - t0) * 1000)
    if 200 <= sc < 300:
        transition_account_active(db, acct.id)
        return {"account_id": acct.id, "ok": True, "status": "ACTIVE", "status_code": sc, "latency_ms": latency_ms}
    if sc in {401, 403}:
        transition_account_banned(db, acct.id, channel_name=channel.name, reason=f"probe_http_{sc}")
        return {"account_id": acct.id, "ok": False, "status": "BANNED", "status_code": sc, "latency_ms": latency_ms}
    if sc == 429:
        transition_account_cooldown(db, acct.id, retry_after_seconds=1800, reason="probe_http_429")
        return {"account_id": acct.id, "ok": False, "status": "COOLDOWN", "status_code": sc, "latency_ms": latency_ms}
    acct.last_checked_at = utcnow()
    db.commit()
    return {"account_id": acct.id, "ok": False, "status": acct.status, "status_code": sc, "latency_ms": latency_ms}


def get_channel_pool_stats(db: Session, channel_id: int) -> dict[str, Any]:
    rows = (
        db.execute(
            select(RelayPoolAccount.status, func.count(RelayPoolAccount.id))
            .where(RelayPoolAccount.channel_id == channel_id)
            .group_by(RelayPoolAccount.status)
        )
        .all()
    )
    counts = {str(st): int(cnt) for st, cnt in rows}
    active = counts.get("ACTIVE", 0)
    cooldown = counts.get("COOLDOWN", 0)
    refreshing = counts.get("REFRESHING", 0)
    banned = counts.get("BANNED", 0)
    disabled = counts.get("DISABLED", 0)
    total = active + cooldown + refreshing + banned
    ratio = (active / total) if total > 0 else 0.0
    return {
        "active": active,
        "cooldown": cooldown,
        "refreshing": refreshing,
        "banned": banned,
        "disabled": disabled,
        "total": total,
        "healthy_ratio": round(ratio, 4),
    }


def get_all_pool_channel_stats(db: Session) -> dict[int, dict[str, Any]]:
    rows = (
        db.execute(
            select(RelayPoolAccount.channel_id, RelayPoolAccount.status, func.count(RelayPoolAccount.id))
            .group_by(RelayPoolAccount.channel_id, RelayPoolAccount.status)
        )
        .all()
    )
    grouped: dict[int, dict[str, int]] = {}
    for cid, st, cnt in rows:
        grouped.setdefault(int(cid), {})[str(st)] = int(cnt)
    out: dict[int, dict[str, Any]] = {}
    for cid, counts in grouped.items():
        active = counts.get("ACTIVE", 0)
        cooldown = counts.get("COOLDOWN", 0)
        refreshing = counts.get("REFRESHING", 0)
        banned = counts.get("BANNED", 0)
        disabled = counts.get("DISABLED", 0)
        total = active + cooldown + refreshing + banned
        out[cid] = {
            "active": active,
            "cooldown": cooldown,
            "refreshing": refreshing,
            "banned": banned,
            "disabled": disabled,
            "total": total,
            "healthy_ratio": round((active / total) if total > 0 else 0.0, 4),
        }
    return out


async def patrol_account_pools(session_factory: sessionmaker) -> dict[str, Any]:
    """Background worker cycle for all `account_pool` channels:
    1. Proactive OAuth token refresh for accounts expiring within 15 minutes
    2. Cooldown expiry recovery probe
    3. <20% healthy watermark alert via unified `app.alerts.send_ops_alert`
    """
    now = utcnow()
    refreshed = 0
    probed = 0
    low_channels: list[dict[str, Any]] = []

    with session_factory() as db:
        pool_channels = (
            db.query(RelayChannel)
            .filter(RelayChannel.auth_type == ACCOUNT_POOL_AUTH, RelayChannel.status != "DISABLED")
            .all()
        )
        ch_ids = [c.id for c in pool_channels]

    for cid in ch_ids:
        with session_factory() as db:
            ch = db.get(RelayChannel, cid)
            if ch is None:
                continue
            expiring = (
                db.query(RelayPoolAccount)
                .filter(
                    RelayPoolAccount.channel_id == cid,
                    RelayPoolAccount.status == "ACTIVE",
                    RelayPoolAccount.refresh_token_enc != "",
                    RelayPoolAccount.token_url != "",
                    RelayPoolAccount.token_expires_at.isnot(None),
                    RelayPoolAccount.token_expires_at <= now + _PROACTIVE_REFRESH_WINDOW,
                )
                .all()
            )
            for acct in expiring:
                if await refresh_pool_account_token(db, ch, acct):
                    refreshed += 1

            cooled = (
                db.query(RelayPoolAccount)
                .filter(
                    RelayPoolAccount.channel_id == cid,
                    RelayPoolAccount.status == "COOLDOWN",
                    (RelayPoolAccount.cooldown_until.is_(None) | (RelayPoolAccount.cooldown_until <= now)),
                )
                .limit(20)
                .all()
            )
            for acct in cooled:
                await probe_pool_account(db, ch, acct)
                probed += 1

            stats = get_channel_pool_stats(db, cid)
            if stats["total"] > 0 and (stats["active"] == 0 or stats["healthy_ratio"] < _LOW_WATERMARK_RATIO):
                low_channels.append({"channel_id": cid, "name": ch.name, **stats})
                sev = "error" if stats["active"] == 0 else "warning"
                title = f"号池渠道 [{ch.name}] 可用账号已耗尽" if stats["active"] == 0 else f"号池渠道 [{ch.name}] 水位低于 20%"
                send_ops_alert(
                    title,
                    (
                        f"号池渠道 `{ch.name}` (#{cid}) 当前 Active={stats['active']} / Total={stats['total']} "
                        f"({stats['healthy_ratio'] * 100:.0f}%)，Cooldown={stats['cooldown']}，Banned={stats['banned']}。"
                    ),
                    severity=sev,
                    dedup_key=f"relay:acct_pool_low:{cid}:{stats['active'] == 0}",
                    cooldown_seconds=600,
                    metadata={"channel_id": cid, **stats},
                )

    return {"refreshed": refreshed, "probed": probed, "low_pool_channels": low_channels}
