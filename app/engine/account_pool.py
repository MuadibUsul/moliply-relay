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
from datetime import datetime, timedelta
from decimal import Decimal
import hashlib
import ipaddress
import json
import logging
import random
import socket
import time
from urllib.parse import urlsplit
import uuid
from typing import Any, Mapping

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.alerts import send_ops_alert
from app.crypto import decrypt_text, encrypt_text
from app.engine import adapters
from app.engine.credentials import ResolvedCredential
from app.engine.state_store import state_store
from app.models import RelayChannel, RelayPoolAccount, RelayPoolProxy, RelayProviderLedger, utcnow

logger = logging.getLogger(__name__)

ACCOUNT_POOL_AUTH = "account_pool"
POOL_STATES = frozenset({"ACTIVE", "COOLDOWN", "REFRESHING", "BANNED", "DISABLED"})
_DEFAULT_COOLDOWN_MIN_SEC = 30 * 60
_DEFAULT_COOLDOWN_MAX_SEC = 180 * 60
_PROACTIVE_REFRESH_WINDOW = timedelta(minutes=15)
_LOW_WATERMARK_RATIO = 0.20
PROVIDER_SHARE_RATIO = Decimal("0.70")  # 70% to account owner, 30% platform fee


def is_account_resting(acct: RelayPoolAccount, now: datetime | None = None) -> bool:
    """True when the account is inside its daily human-like UTC rest window (轮休中)."""
    start_h = int(getattr(acct, "rest_start_hour_utc", -1) if getattr(acct, "rest_start_hour_utc", None) is not None else -1)
    dur_h = int(getattr(acct, "rest_duration_hours", 4) or 4)
    if start_h < 0 or start_h > 23 or dur_h <= 0 or dur_h >= 24:
        return False
    cur_h = (now or utcnow()).hour
    end_h = (start_h + dur_h) % 24
    if start_h < end_h:
        return start_h <= cur_h < end_h
    return cur_h >= start_h or cur_h < end_h


def _check_account_rate_limits(acct: RelayPoolAccount) -> bool:
    """Enforce per-account RPM & RPH soft throttling to mimic human usage."""
    rpm = int(getattr(acct, "rpm_limit", 0) or 0)
    if rpm > 0:
        ok, _ = state_store.check_rpm("pool_acct_rpm", acct.id, rpm)
        if not ok:
            return False
    rph = int(getattr(acct, "rph_limit", 0) or 0)
    if rph > 0:
        # Approximate hourly cap via token-bucket RPM at rph/60 with burst=rph
        ok_h, _ = state_store.check_rpm("pool_acct_rph", acct.id, max(1, rph // 60), burst_ratio=1.0)
        if not ok_h:
            return False
    return True


_INTERNAL_PROXY_HOSTS = frozenset({
    "localhost", "localhost.localdomain", "redis", "postgres", "postgresql",
    "metadata", "metadata.google.internal", "host.docker.internal",
})


def validate_public_proxy_url(proxy_url: str) -> None:
    """Reject loopback/private/link-local/metadata hosts on untrusted user-supplied proxies (SSRF guard)."""
    parsed = urlsplit((proxy_url or "").strip())
    if parsed.scheme.lower() not in {"http", "https", "socks5", "socks5h"}:
        raise ValueError("代理地址必须以 http://、https:// 或 socks5:// 开头")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("代理地址缺少主机名")
    if host in _INTERNAL_PROXY_HOSTS or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError("禁止使用内网或本机地址作为代理节点")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ValueError("禁止使用内网、回环或云元数据 IP 作为代理节点")
        return
    try:
        infos = socket.getaddrinfo(host, parsed.port or 8080, type=socket.SOCK_STREAM)
    except OSError:
        return
    for _, _, _, _, sockaddr in infos:
        try:
            resolved = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            continue
        if (
            resolved.is_private
            or resolved.is_loopback
            or resolved.is_link_local
            or resolved.is_multicast
            or resolved.is_reserved
            or resolved.is_unspecified
        ):
            raise ValueError("代理域名解析指向受限内网 IP，已拦截")


async def verify_proxy_quality(
    proxy_url: str,
    *,
    max_tcp_ms: int = 1000,
    max_ttfb_ms: int = 2000,
    probe_url: str = "https://api.openai.com/v1/models",
) -> dict[str, Any]:
    """Speed-gate check for static egress proxies: TCP connect <= 1s & HTTPS TTFB <= 2s."""
    parsed = urlsplit(proxy_url.strip())
    host = parsed.hostname
    port = parsed.port or (1080 if parsed.scheme.startswith("socks") else 8080)
    if not host:
        return {"ok": False, "tcp_ms": 0, "ttfb_ms": 0, "detail": "代理地址缺少主机名"}

    t_tcp0 = time.monotonic()
    try:
        loop = asyncio.get_running_loop()
        fut = loop.run_in_executor(None, lambda: socket.create_connection((host, port), timeout=max_tcp_ms / 1000.0))
        sock = await asyncio.wait_for(fut, timeout=(max_tcp_ms / 1000.0) + 0.5)
        sock.close()
        tcp_ms = int((time.monotonic() - t_tcp0) * 1000)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "tcp_ms": int((time.monotonic() - t_tcp0) * 1000), "ttfb_ms": 0, "detail": f"TCP 连接失败或超时 ({type(exc).__name__})"}

    if tcp_ms > max_tcp_ms:
        return {"ok": False, "tcp_ms": tcp_ms, "ttfb_ms": 0, "detail": f"TCP 延迟 {tcp_ms}ms 超过门槛 {max_tcp_ms}ms"}

    t_http0 = time.monotonic()
    try:
        async with httpx.AsyncClient(proxy=proxy_url.strip(), timeout=max(3.0, max_ttfb_ms / 1000.0 + 1.0), follow_redirects=False) as client:
            resp = await client.get(probe_url)
            _ = resp.status_code
        ttfb_ms = int((time.monotonic() - t_http0) * 1000)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "tcp_ms": tcp_ms, "ttfb_ms": int((time.monotonic() - t_http0) * 1000), "detail": f"HTTPS 代理握手失败 ({type(exc).__name__})"}

    if ttfb_ms > max_ttfb_ms:
        return {"ok": False, "tcp_ms": tcp_ms, "ttfb_ms": ttfb_ms, "detail": f"首字节延迟 {ttfb_ms}ms 超过门槛 {max_ttfb_ms}ms"}

    return {"ok": True, "tcp_ms": tcp_ms, "ttfb_ms": ttfb_ms, "detail": "ok"}


def compute_account_fingerprint(provider_type: str, identity: str) -> str:
    """Stable SHA-256 fingerprint preventing duplicate hosting of the same upstream account."""
    raw = f"{(provider_type or 'openai').strip().lower()}:{(identity or '').strip().lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def update_account_window_from_headers(
    db: Session,
    account_id: int,
    headers: Mapping[str, str] | None,
) -> None:
    """Parse upstream ratelimit remaining/limit headers and update real 5h/week quota percentages."""
    if not headers:
        return
    lower = {k.lower(): v for k, v in headers.items()}
    pairs = (
        ("anthropic-ratelimit-tokens-remaining", "anthropic-ratelimit-tokens-limit"),
        ("anthropic-ratelimit-requests-remaining", "anthropic-ratelimit-requests-limit"),
        ("x-ratelimit-remaining-tokens", "x-ratelimit-limit-tokens"),
        ("x-ratelimit-remaining-requests", "x-ratelimit-limit-requests"),
    )
    ratios: list[float] = []
    for rem_k, lim_k in pairs:
        try:
            rem = float(lower.get(rem_k, ""))
            lim = float(lower.get(lim_k, ""))
            if lim > 0 and rem >= 0:
                ratios.append(max(0.0, min(1.0, rem / lim)))
        except ValueError:
            continue
    if not ratios:
        return
    pct = int(round(min(ratios) * 100))
    acct = db.get(RelayPoolAccount, account_id)
    if acct is not None and acct.window_5h_remaining_pct != pct:
        acct.window_5h_remaining_pct = pct
        db.commit()


def settle_provider_earning(
    db: Session,
    account_id: int,
    *,
    request_id: str,
    model: str,
    retail_usd: Decimal,
) -> Decimal:
    """Idempotently credit the owner of a user-hosted shared pool account (70% provider / 30% platform)."""
    acct = db.get(RelayPoolAccount, account_id)
    if acct is None:
        return Decimal("0")
    req_id = (request_id or "").strip()[:64]
    if req_id:
        existing = db.query(RelayProviderLedger.id).filter(RelayProviderLedger.request_id == req_id).first()
        if existing is not None:
            return Decimal("0")
    acct.total_requests = int(acct.total_requests or 0) + 1
    acct.reputation_score = min(100, int(acct.reputation_score or 50) + 1)
    owner = (acct.owner_email or "").strip().lower()
    share = Decimal("0")
    if owner and retail_usd > 0:
        share = (Decimal(retail_usd) * PROVIDER_SHARE_RATIO).quantize(Decimal("0.000001"))
        fee = (Decimal(retail_usd) - share).quantize(Decimal("0.000001"))
        acct.total_earned_usd = (Decimal(acct.total_earned_usd or 0) + share).quantize(Decimal("0.000001"))
        db.add(
            RelayProviderLedger(
                owner_email=owner,
                account_id=acct.id,
                request_id=req_id,
                model=model[:96],
                retail_usd=Decimal(retail_usd).quantize(Decimal("0.000001")),
                provider_share_usd=share,
                platform_fee_usd=fee,
            )
        )
    db.commit()
    return share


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
        rep_factor = max(0.2, int(getattr(a, "reputation_score", 50) or 50) / 50.0)
        w5h_factor = max(0.1, int(getattr(a, "window_5h_remaining_pct", 100) or 100) / 100.0)
        w = (max(1, int(a.weight or 10)) * max(1, int(a.remaining_quota or 100)) * rep_factor * w5h_factor) / (load + 1.0)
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
        if is_account_resting(a, now):
            continue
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
                if _check_account_rate_limits(a) and state_store.acquire_slot(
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
        if not _check_account_rate_limits(chosen):
            continue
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
    acct.ban_count = int(getattr(acct, "ban_count", 0) or 0) + 1
    if getattr(acct, "first_banned_at", None) is None:
        acct.first_banned_at = utcnow()
    acct.reputation_score = max(0, int(getattr(acct, "reputation_score", 50) or 50) - 25)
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


_DIRECT_PROBE_CLIENT: httpx.AsyncClient | None = None


def _get_direct_probe_client() -> httpx.AsyncClient:
    """Reusable keep-alive HTTP client for direct probes (avoids repeated TCP+TLS handshakes)."""
    global _DIRECT_PROBE_CLIENT
    if _DIRECT_PROBE_CLIENT is None or _DIRECT_PROBE_CLIENT.is_closed:
        _DIRECT_PROBE_CLIENT = httpx.AsyncClient(
            timeout=10.0,
            follow_redirects=False,
            limits=httpx.Limits(max_connections=64, max_keepalive_connections=32, keepalive_expiry=30.0),
        )
    return _DIRECT_PROBE_CLIENT


async def close_probe_client() -> None:
    """Cleanly close the shared direct probe client during application shutdown."""
    global _DIRECT_PROBE_CLIENT
    if _DIRECT_PROBE_CLIENT is not None and not _DIRECT_PROBE_CLIENT.is_closed:
        await _DIRECT_PROBE_CLIENT.aclose()
    _DIRECT_PROBE_CLIENT = None


def _extract_error_snippet(body_text: str) -> str:
    raw = (body_text or "").strip()
    if not raw:
        return ""
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            err = obj.get("error")
            if isinstance(err, dict):
                msg = str(err.get("message") or err.get("code") or err.get("type") or "").strip()
                if msg:
                    return msg[:140]
            msg = str(obj.get("message") or obj.get("detail") or "").strip()
            if msg:
                return msg[:140]
    except ValueError:
        pass
    low = raw.lower()
    if "<html" in low or "<!doctype" in low:
        if "cloudflare" in low or "cf-ray" in low or "attention required" in low:
            return "Cloudflare 防护拦截"
        return "上游返回 HTML 拦截页"
    return " ".join(raw.split())[:140]


def _classify_probe_403(body_text: str, has_proxy: bool) -> tuple[str, str]:
    """Distinguish real credential bans from IP/region/Cloudflare 403 blocks."""
    low = (body_text or "").lower()
    snippet = _extract_error_snippet(body_text)
    hard_ban_markers = ("invalid_api_key", "account_deactivated", "deactivated", "revoked", "suspended", "terminated", "billing_not_active")
    if any(m in low for m in hard_ban_markers):
        return "BANNED", f"凭证已被官方停用(403){(': ' + snippet) if snippet else ''}"
    if not has_proxy:
        return "COOLDOWN", f"服务器直连IP被拦截(403)，请绑定静态代理后点恢复{(' · ' + snippet) if snippet else ''}"
    ip_markers = ("cloudflare", "cf-ray", "unsupported_country", "country", "region", "<!doctype", "<html", "attention required", "access denied")
    if any(m in low for m in ip_markers):
        return "COOLDOWN", f"当前代理IP/地区被上游拦截(403)，建议换节点{(' · ' + snippet) if snippet else ''}"
    return "COOLDOWN", f"上游拒绝访问(403，可能权限不足或需换代理){(' · ' + snippet) if snippet else ''}"


async def probe_pool_account(
    db: Session,
    channel: RelayChannel,
    acct: RelayPoolAccount,
) -> dict[str, Any]:
    """Probe a single pool account via its isolated egress proxy and update its state with plain-language reason."""
    t0 = time.monotonic()
    try:
        cred, _ = _build_credential(db, channel, acct)
    except ValueError as exc:
        transition_account_banned(db, acct.id, channel_name=channel.name, reason="凭证为空，请重新填写密钥")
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

    has_proxy = bool((cred.proxy_url or "").strip())
    body_text = ""
    try:
        if has_proxy:
            async with httpx.AsyncClient(proxy=cred.proxy_url, timeout=10.0, follow_redirects=False) as client:
                resp = await client.get(base + probe_path, headers=headers)
        else:
            client = _get_direct_probe_client()
            resp = await client.get(base + probe_path, headers=headers)
        sc = resp.status_code
        body_text = resp.text[:1024] if sc >= 400 else ""
    except (httpx.HTTPError, ValueError) as exc:
        latency_ms = int((time.monotonic() - t0) * 1000)
        acct.last_checked_at = utcnow()
        db.commit()
        return {"account_id": acct.id, "ok": False, "status": acct.status, "latency_ms": latency_ms, "detail": f"网络/代理连接失败: {type(exc).__name__}"}

    latency_ms = int((time.monotonic() - t0) * 1000)
    if 200 <= sc < 300:
        transition_account_active(db, acct.id)
        return {"account_id": acct.id, "ok": True, "status": "ACTIVE", "status_code": sc, "latency_ms": latency_ms}
    if sc == 401:
        snippet = _extract_error_snippet(body_text)
        reason = f"密钥无效或已过期(401){(': ' + snippet) if snippet else ''}"
        transition_account_banned(db, acct.id, channel_name=channel.name, reason=reason)
        return {"account_id": acct.id, "ok": False, "status": "BANNED", "status_code": sc, "latency_ms": latency_ms, "detail": reason}
    if sc == 403:
        target_status, reason = _classify_probe_403(body_text, has_proxy)
        if target_status == "BANNED":
            transition_account_banned(db, acct.id, channel_name=channel.name, reason=reason)
        else:
            transition_account_cooldown(db, acct.id, retry_after_seconds=300, reason=reason)
        return {"account_id": acct.id, "ok": False, "status": target_status, "status_code": sc, "latency_ms": latency_ms, "detail": reason}
    if sc == 429:
        reason = "触发上游限流或配额暂满(429)，已自动冷却 30 分钟"
        transition_account_cooldown(db, acct.id, retry_after_seconds=1800, reason=reason)
        return {"account_id": acct.id, "ok": False, "status": "COOLDOWN", "status_code": sc, "latency_ms": latency_ms, "detail": reason}
    acct.last_checked_at = utcnow()
    db.commit()
    return {"account_id": acct.id, "ok": False, "status": acct.status, "status_code": sc, "latency_ms": latency_ms, "detail": f"上游返回 HTTP {sc}"}


async def probe_channel_pool_concurrent(
    channel_id: int,
    session_factory,
    *,
    max_concurrency: int = 16,
) -> list[dict[str, Any]]:
    """Concurrently probe all accounts in an account_pool channel (10x-30x faster than serial)."""
    with session_factory() as db:
        ch = db.get(RelayChannel, channel_id)
        if ch is None:
            return []
        acct_ids = [
            int(r[0])
            for r in db.query(RelayPoolAccount.id)
            .filter(RelayPoolAccount.channel_id == channel_id)
            .order_by(RelayPoolAccount.id.asc())
            .all()
        ]
    if not acct_ids:
        return []

    sem = asyncio.Semaphore(max(1, min(32, max_concurrency)))

    async def _one(aid: int) -> dict[str, Any]:
        async with sem:
            with session_factory() as s:
                ch_row = s.get(RelayChannel, channel_id)
                acct_row = s.get(RelayPoolAccount, aid)
                if ch_row is None or acct_row is None:
                    return {"account_id": aid, "ok": False, "status": "MISSING"}
                return await probe_pool_account(s, ch_row, acct_row)

    return list(await asyncio.gather(*(_one(aid) for aid in acct_ids)))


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
