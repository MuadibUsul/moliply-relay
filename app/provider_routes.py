"""Crowdsourced Shared Account Pool & Provider Earnings routes.

Gives authenticated users a DeRouter-style "Earn by hosting idle subscriptions" experience
natively inside `moliply-relay`:
  - Sanitized public Shared Pool Dashboard (`/api/v1/pool/dashboard`)
  - OpenAI Codex Device Code OAuth onboarding (`/api/v1/provider/codex/device/*`)
  - Anthropic Claude PKCE OAuth onboarding (`/api/v1/provider/claude/oauth/*`)
  - Batch RefreshToken / SessionKey import (`/api/v1/provider/accounts/import`)
  - Static egress proxy registration with TCP/TTFB speed gate (`/api/v1/provider/proxies`)
  - Real-time provider earnings, instant credit-transfer & withdrawal requests (`/api/v1/provider/payouts/*`)
  - Admin payout approval queue (`/api/v1/admin/relay/provider-payouts/*`)
"""

from __future__ import annotations

from datetime import timedelta
from decimal import Decimal
import random
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.alerts import send_ops_alert
from app.auth_routes import require_admin, require_user
from app.crypto import decrypt_text, encrypt_text
from app.database import get_db
from app.engine import account_pool, codex_device
from app.engine.state_store import state_store
from app.models import (
    RelayAdminAuditLog,
    RelayApiKey,
    RelayChannel,
    RelayPoolAccount,
    RelayPoolProxy,
    RelayProviderLedger,
    RelayProviderPayout,
    RelayUser,
    utcnow,
)

provider_router = APIRouter(prefix="/api/v1", tags=["provider-pool"])
provider_admin_router = APIRouter(
    prefix="/api/v1/admin/relay", tags=["admin-provider"], dependencies=[Depends(require_admin)]
)

_MIN_PAYOUT_USD = Decimal("1.00")


def _ensure_shared_pool_channel(db: Session, provider_type: str) -> RelayChannel:
    """Idempotently ensure the platform's shared `account_pool` channel exists for codex or claude."""
    ptype = (provider_type or "codex").strip().lower()
    if ptype == "claude":
        name = "Claude-共享号池"
        proto = "anthropic"
        base_url = "https://api.anthropic.com"
        models = ["claude-*"]
    else:
        name = "Codex-共享号池"
        proto = "openai"
        base_url = "https://api.openai.com/v1"
        models = ["gpt-*", "o1*", "o3*", "o4*", "codex*"]

    ch = db.query(RelayChannel).filter(RelayChannel.name == name).first()
    if ch is not None:
        return ch
    ch = RelayChannel(
        name=name,
        protocol=proto,
        auth_type=account_pool.ACCOUNT_POOL_AUTH,
        base_url=base_url,
        models_json=models,
        group_slug="default",
        pool_tag=f"shared-{ptype}",
        weight=20,
        priority=5,
        max_concurrency=200,
        rpm_limit=600,
        status="ACTIVE",
    )
    db.add(ch)
    db.commit()
    db.refresh(ch)
    return ch


def _provider_balance(db: Session, owner_email: str) -> tuple[Decimal, Decimal, Decimal]:
    """Return `(total_earned, locked_or_paid, available_balance)` for `owner_email`."""
    email = owner_email.strip().lower()
    earned_raw = (
        db.query(func.coalesce(func.sum(RelayProviderLedger.provider_share_usd), 0))
        .filter(RelayProviderLedger.owner_email == email)
        .scalar()
    )
    used_raw = (
        db.query(func.coalesce(func.sum(RelayProviderPayout.amount_usd), 0))
        .filter(
            RelayProviderPayout.owner_email == email,
            RelayProviderPayout.status.in_(["PENDING", "PAID"]),
        )
        .scalar()
    )
    earned = Decimal(str(earned_raw or 0)).quantize(Decimal("0.000001"))
    used = Decimal(str(used_raw or 0)).quantize(Decimal("0.000001"))
    avail = max(Decimal("0"), earned - used).quantize(Decimal("0.000001"))
    return earned, used, avail


def _pick_platform_proxy_by_region(db: Session, region: str) -> tuple[int | None, str | None]:
    """Select the least-loaded active platform-owned proxy in `region` (or any region if 'auto')."""
    reg = (region or "").strip()
    q = db.query(RelayPoolProxy).filter(RelayPoolProxy.status == "ACTIVE", RelayPoolProxy.owner_email == "")
    if reg and reg.lower() != "auto":
        q = q.filter(func.lower(RelayPoolProxy.region) == reg.lower())
    proxies = q.order_by(RelayPoolProxy.id.asc()).all()
    if not proxies:
        return None, None
    counts = dict(
        db.query(RelayPoolAccount.proxy_id, func.count(RelayPoolAccount.id))
        .filter(RelayPoolAccount.proxy_id.isnot(None))
        .group_by(RelayPoolAccount.proxy_id)
        .all()
    )
    cands = [
        (int(counts.get(p.id, 0)), p)
        for p in proxies
        if int(counts.get(p.id, 0)) < max(1, int(p.max_accounts or 5))
    ]
    if not cands:
        return None, None
    cands.sort(key=lambda x: x[0])
    chosen = cands[0][1]
    try:
        return chosen.id, decrypt_text(chosen.proxy_url_enc).strip()
    except Exception:  # noqa: BLE001
        return None, None


def _resolve_user_proxy_url(
    db: Session,
    owner_email: str,
    proxy_id: int | None,
    region: str = "",
) -> tuple[int | None, str | None]:
    if proxy_id:
        px = db.get(RelayPoolProxy, proxy_id)
        if px is None or px.status != "ACTIVE":
            raise HTTPException(status_code=404, detail="所选出口代理不可用")
        if px.owner_email and px.owner_email.lower() != owner_email.lower():
            raise HTTPException(status_code=403, detail="无权使用他人私有代理")
        try:
            return px.id, decrypt_text(px.proxy_url_enc).strip()
        except Exception:  # noqa: BLE001
            return None, None
    if region:
        return _pick_platform_proxy_by_region(db, region)
    return _pick_platform_proxy_by_region(db, "auto")


@provider_router.get("/provider/regions")
def list_platform_regions(db: Session = Depends(get_db)) -> dict[str, Any]:
    """List platform-provided static egress IP regions and remaining account slots."""
    proxies = (
        db.query(RelayPoolProxy)
        .filter(RelayPoolProxy.status == "ACTIVE", RelayPoolProxy.owner_email == "")
        .order_by(RelayPoolProxy.id.asc())
        .all()
    )
    counts = dict(
        db.query(RelayPoolAccount.proxy_id, func.count(RelayPoolAccount.id))
        .filter(RelayPoolAccount.proxy_id.isnot(None))
        .group_by(RelayPoolAccount.proxy_id)
        .all()
    )
    grouped: dict[str, dict[str, int]] = {}
    for p in proxies:
        reg = (p.region or "默认节点").strip()
        used = int(counts.get(p.id, 0))
        cap = max(1, int(p.max_accounts or 5))
        rem = max(0, cap - used)
        st = grouped.setdefault(reg, {"nodes": 0, "available_slots": 0, "total_slots": 0})
        st["nodes"] += 1
        st["available_slots"] += rem
        st["total_slots"] += cap
    regions = [
        {"region": reg, "nodes": v["nodes"], "available_slots": v["available_slots"], "total_slots": v["total_slots"]}
        for reg, v in sorted(grouped.items(), key=lambda kv: (-kv[1]["available_slots"], kv[0]))
    ]
    return {"regions": regions}


# ---------------------------------------------------------------------------
# 1. Public / Sanitized Shared Pool Dashboard
# ---------------------------------------------------------------------------

@provider_router.get("/pool/dashboard")
def get_shared_pool_dashboard(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Sanitized real-time view of the platform's shared account pool (zero PII)."""
    now = utcnow()
    rows = db.query(RelayPoolAccount).filter(RelayPoolAccount.status != "DISABLED").all()
    inflight_map = state_store.count_slots_batch([f"pool_acct:{a.id}" for a in rows]) if rows else {}

    total_accounts = len(rows)
    schedulable = 0
    full_busy = 0
    cooldown = 0
    resting = 0
    banned = 0
    total_capacity = 0
    total_inflight = 0
    by_provider: dict[str, dict[str, Any]] = {
        "claude": {"total": 0, "schedulable": 0, "w5h_sum": 0, "week_sum": 0, "tiers": {}},
        "codex": {"total": 0, "schedulable": 0, "w5h_sum": 0, "week_sum": 0, "tiers": {}},
    }

    for a in rows:
        ptype = "claude" if (a.provider_type or "").lower() == "claude" else "codex"
        grp = by_provider[ptype]
        grp["total"] += 1
        grp["w5h_sum"] += int(a.window_5h_remaining_pct or 100)
        grp["week_sum"] += int(a.window_week_remaining_pct or 100)
        tier = (a.plan_tier or "Plus").strip() or "Plus"
        t_stat = grp["tiers"].setdefault(tier, {"schedulable": 0, "total": 0})
        t_stat["total"] += 1

        inf = inflight_map.get(f"pool_acct:{a.id}", 0)
        total_inflight += inf
        max_c = max(1, int(a.max_concurrency or 4))

        if a.status == "BANNED":
            banned += 1
        elif a.status == "COOLDOWN" and (a.cooldown_until is None or a.cooldown_until > now):
            cooldown += 1
        elif account_pool.is_account_resting(a, now):
            resting += 1
        elif a.status == "ACTIVE":
            total_capacity += max_c
            if inf >= max_c:
                full_busy += 1
            else:
                schedulable += 1
                grp["schedulable"] += 1
                t_stat["schedulable"] += 1

    def _avg(s: int, n: int) -> int:
        return round(s / n) if n > 0 else 100

    return {
        "snapshot_utc": now.isoformat() + "Z",
        "total_accounts": total_accounts,
        "schedulable": schedulable,
        "full_busy": full_busy,
        "cooldown": cooldown,
        "resting": resting,
        "banned": banned,
        "concurrency_capacity": total_capacity,
        "inflight_requests": total_inflight,
        "providers": {
            k: {
                "total": v["total"],
                "schedulable": v["schedulable"],
                "avg_5h_pct": _avg(v["w5h_sum"], v["total"]),
                "avg_week_pct": _avg(v["week_sum"], v["total"]),
                "tiers": v["tiers"],
            }
            for k, v in by_provider.items()
        },
    }


# ---------------------------------------------------------------------------
# 2. User Provider Workspace: Overview, Codex Device Auth, Claude OAuth, Import
# ---------------------------------------------------------------------------

@provider_router.get("/provider/overview")
def get_provider_overview(
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    email = user.email.strip().lower()
    now = utcnow()
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    week_start = now - timedelta(days=7)

    today_usd = Decimal(
        str(
            db.query(func.coalesce(func.sum(RelayProviderLedger.provider_share_usd), 0))
            .filter(RelayProviderLedger.owner_email == email, RelayProviderLedger.created_at >= day_start)
            .scalar()
            or 0
        )
    )
    today_tasks = (
        db.query(func.count(RelayProviderLedger.id))
        .filter(RelayProviderLedger.owner_email == email, RelayProviderLedger.created_at >= day_start)
        .scalar()
        or 0
    )
    week_usd = Decimal(
        str(
            db.query(func.coalesce(func.sum(RelayProviderLedger.provider_share_usd), 0))
            .filter(RelayProviderLedger.owner_email == email, RelayProviderLedger.created_at >= week_start)
            .scalar()
            or 0
        )
    )
    week_tasks = (
        db.query(func.count(RelayProviderLedger.id))
        .filter(RelayProviderLedger.owner_email == email, RelayProviderLedger.created_at >= week_start)
        .scalar()
        or 0
    )
    total_tasks = (
        db.query(func.count(RelayProviderLedger.id))
        .filter(RelayProviderLedger.owner_email == email)
        .scalar()
        or 0
    )
    total_earned, used_payouts, available_usd = _provider_balance(db, email)

    accts = (
        db.query(RelayPoolAccount)
        .filter(RelayPoolAccount.owner_email == email)
        .order_by(RelayPoolAccount.id.desc())
        .all()
    )
    inflight_map = state_store.count_slots_batch([f"pool_acct:{a.id}" for a in accts]) if accts else {}
    p_names = {p.id: (f"{p.name} ({p.region})" if p.region else p.name) for p in db.query(RelayPoolProxy).all()}

    counts = {"schedulable": 0, "cooldown": 0, "resting": 0, "banned": 0, "disabled": 0}
    serialized = []
    for a in accts:
        is_rest = a.status == "ACTIVE" and account_pool.is_account_resting(a, now)
        if a.status == "BANNED":
            counts["banned"] += 1
            eff_state = "BANNED"
        elif a.status == "DISABLED":
            counts["disabled"] += 1
            eff_state = "DISABLED"
        elif a.status == "COOLDOWN" and (a.cooldown_until is None or a.cooldown_until > now):
            counts["cooldown"] += 1
            eff_state = "COOLDOWN"
        elif is_rest:
            counts["resting"] += 1
            eff_state = "RESTING"
        else:
            counts["schedulable"] += 1
            eff_state = "ACTIVE"

        lifespan_days = max(1, (now - (a.created_at or now)).days + 1)
        rest_window = ""
        if a.rest_start_hour_utc is not None and a.rest_start_hour_utc >= 0:
            end_h = (a.rest_start_hour_utc + (a.rest_duration_hours or 4)) % 24
            rest_window = f"{a.rest_start_hour_utc:02d}:00–{end_h:02d}:00 UTC"

        serialized.append({
            "id": a.id,
            "provider_type": a.provider_type or "codex",
            "plan_tier": a.plan_tier or "Plus",
            "label": a.label or f"#{a.id}",
            "status": eff_state,
            "reputation_score": int(a.reputation_score or 50),
            "inflight": inflight_map.get(f"pool_acct:{a.id}", 0),
            "max_concurrency": int(a.max_concurrency or 4),
            "rpm_limit": int(a.rpm_limit or 20),
            "rph_limit": int(a.rph_limit or 185),
            "rest_window": rest_window,
            "window_5h_pct": int(a.window_5h_remaining_pct or 100),
            "window_week_pct": int(a.window_week_remaining_pct or 100),
            "proxy_name": p_names.get(a.proxy_id, "平台默认出口") if a.proxy_id else "平台默认出口",
            "total_requests": int(a.total_requests or 0),
            "total_earned_usd": float(Decimal(a.total_earned_usd or 0)),
            "lifespan_days": lifespan_days,
            "ban_count": int(a.ban_count or 0),
            "ban_reason": a.ban_reason or "",
            "created_at": a.created_at.isoformat() + "Z" if a.created_at else None,
        })

    return {
        "share_ratio_pct": int(account_pool.PROVIDER_SHARE_RATIO * 100),
        "min_payout_usd": float(_MIN_PAYOUT_USD),
        "earnings": {
            "today_usd": round(float(today_usd), 4),
            "today_tasks": int(today_tasks),
            "week_usd": round(float(week_usd), 4),
            "week_tasks": int(week_tasks),
            "total_usd": round(float(total_earned), 4),
            "total_tasks": int(total_tasks),
            "paid_or_pending_usd": round(float(used_payouts), 4),
            "available_usd": round(float(available_usd), 4),
        },
        "counts": counts,
        "accounts": serialized,
    }


class DeviceStartReq(BaseModel):
    proxy_id: int | None = None
    region: str = Field(default="auto", max_length=48)


class DevicePollReq(BaseModel):
    session_id: str = Field(min_length=4, max_length=128)


class ClaudeCompleteReq(BaseModel):
    session_id: str = Field(min_length=4, max_length=128)
    code: str = Field(min_length=4, max_length=512)


@provider_router.post("/provider/codex/device/start")
async def provider_codex_device_start(
    body: DeviceStartReq,
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    pid, p_url = _resolve_user_proxy_url(db, user.email, body.proxy_id, body.region)
    try:
        return await codex_device.start_codex_device_auth(
            owner_email=user.email.strip().lower(),
            proxy_id=pid,
            proxy_url=p_url,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from None


@provider_router.post("/provider/codex/device/poll")
async def provider_codex_device_poll(
    body: DevicePollReq,
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    email = user.email.strip().lower()
    res = await codex_device.poll_codex_device_auth(body.session_id, owner_email=email)
    if res.get("status") != "approved":
        return res

    ch = _ensure_shared_pool_channel(db, "codex")
    acct_identity = res.get("account_email") or res["access_token"][:32]
    fp = account_pool.compute_account_fingerprint("codex", acct_identity)
    dup = db.query(RelayPoolAccount).filter(
        RelayPoolAccount.account_fingerprint == fp,
        RelayPoolAccount.status != "DISABLED",
    ).first()
    if dup is not None:
        return {"status": "error", "detail": "该 Codex 订阅账号已在共享池托管中，请勿重复托管"}
    exp_at = utcnow() + timedelta(seconds=max(60, int(res.get("expires_in") or 3600)))
    acct = RelayPoolAccount(
        channel_id=ch.id,
        owner_email=email,
        provider_type="codex",
        plan_tier=res.get("plan_tier") or "Plus",
        account_fingerprint=fp,
        label=res.get("account_email") or f"codex-{email.split('@')[0]}",
        auth_scheme="bearer",
        access_token_enc=encrypt_text(res["access_token"]),
        refresh_token_enc=encrypt_text(res["refresh_token"]) if res.get("refresh_token") else "",
        token_url=res.get("token_url") or codex_device.CODEX_OAUTH_TOKEN_URL,
        token_expires_at=exp_at,
        proxy_id=res.get("proxy_id"),
        status="ACTIVE",
        weight=10,
        remaining_quota=100,
        max_concurrency=4,
        reputation_score=50,
        rpm_limit=20,
        rph_limit=185,
        rest_start_hour_utc=random.randint(0, 23),
        rest_duration_hours=4,
    )
    db.add(acct)
    db.commit()
    db.refresh(acct)
    return {"status": "approved", "account_id": acct.id, "label": acct.label, "plan_tier": acct.plan_tier}


@provider_router.post("/provider/claude/oauth/start")
def provider_claude_oauth_start(
    body: DeviceStartReq,
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    pid, p_url = _resolve_user_proxy_url(db, user.email, body.proxy_id, body.region)
    return codex_device.start_claude_oauth_pkce(
        owner_email=user.email.strip().lower(),
        proxy_id=pid,
        proxy_url=p_url,
    )


@provider_router.post("/provider/claude/oauth/complete")
async def provider_claude_oauth_complete(
    body: ClaudeCompleteReq,
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    email = user.email.strip().lower()
    try:
        res = await codex_device.complete_claude_oauth_pkce(body.session_id, body.code, owner_email=email)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    ch = _ensure_shared_pool_channel(db, "claude")
    acct_identity = res.get("account_email") or res["access_token"][:32]
    fp = account_pool.compute_account_fingerprint("claude", acct_identity)
    dup = db.query(RelayPoolAccount).filter(
        RelayPoolAccount.account_fingerprint == fp,
        RelayPoolAccount.status != "DISABLED",
    ).first()
    if dup is not None:
        raise HTTPException(status_code=409, detail="该 Claude 订阅账号已在共享池托管中，请勿重复托管")
    exp_at = utcnow() + timedelta(seconds=max(60, int(res.get("expires_in") or 3600)))
    acct = RelayPoolAccount(
        channel_id=ch.id,
        owner_email=email,
        provider_type="claude",
        plan_tier=res.get("plan_tier") or "Pro",
        account_fingerprint=fp,
        label=res.get("account_email") or f"claude-{email.split('@')[0]}",
        auth_scheme="bearer",
        access_token_enc=encrypt_text(res["access_token"]),
        refresh_token_enc=encrypt_text(res["refresh_token"]) if res.get("refresh_token") else "",
        token_url=res.get("token_url") or codex_device.CLAUDE_TOKEN_URL,
        token_expires_at=exp_at,
        extra_headers_json={"anthropic-beta": "oauth-2025-04-20"},
        proxy_id=res.get("proxy_id"),
        status="ACTIVE",
        weight=10,
        remaining_quota=100,
        max_concurrency=4,
        reputation_score=50,
        rpm_limit=20,
        rph_limit=185,
        rest_start_hour_utc=random.randint(0, 23),
        rest_duration_hours=4,
    )
    db.add(acct)
    db.commit()
    db.refresh(acct)
    return {"status": "approved", "account_id": acct.id, "label": acct.label, "plan_tier": acct.plan_tier}


class ProviderBatchImportReq(BaseModel):
    provider_type: str = Field(pattern=r"^(codex|claude)$")
    lines: list[str] = Field(min_length=1, max_length=100)
    proxy_id: int | None = None
    region: str = Field(default="auto", max_length=48)
    exchange_refresh_token: bool = False


@provider_router.post("/provider/accounts/import")
async def provider_batch_import_accounts(
    body: ProviderBatchImportReq,
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    email = user.email.strip().lower()
    pid, p_url = _resolve_user_proxy_url(db, email, body.proxy_id, body.region)
    ch = _ensure_shared_pool_channel(db, body.provider_type)

    added = 0
    errors: list[str] = []
    for idx, raw in enumerate(body.lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        parts = [p.strip() for p in s.split("|")]
        label = parts[0] if len(parts) >= 2 and parts[0] else f"{body.provider_type}-{idx}"
        tok = parts[1] if len(parts) >= 2 else parts[0]
        if not tok:
            continue

        access_tok = tok
        refresh_tok = ""
        token_url = ""
        exp_at = None
        plan_tier = "Plus" if body.provider_type == "codex" else "Pro"

        if body.provider_type == "codex" and body.exchange_refresh_token:
            try:
                ex = await codex_device.exchange_codex_refresh_token(tok, proxy_url=p_url)
                access_tok = ex["access_token"]
                refresh_tok = ex["refresh_token"]
                token_url = ex["token_url"]
                exp_at = utcnow() + timedelta(seconds=max(60, int(ex.get("expires_in") or 3600)))
                if ex.get("account_email"):
                    label = ex["account_email"]
                plan_tier = ex.get("plan_tier") or "Plus"
            except RuntimeError as exc:
                errors.append(f"第 {idx} 行: {exc}")
                continue

        fp = account_pool.compute_account_fingerprint(body.provider_type, label if "@" in label else tok)
        if db.query(RelayPoolAccount.id).filter(
            RelayPoolAccount.account_fingerprint == fp,
            RelayPoolAccount.status != "DISABLED",
        ).first() is not None:
            errors.append(f"第 {idx} 行: 该账号已在池中，跳过重复托管")
            continue
        extra_hdrs = {"anthropic-beta": "oauth-2025-04-20"} if body.provider_type == "claude" and access_tok.startswith("sk-ant-oat") else {}
        scheme = "x-api-key" if (body.provider_type == "claude" and not extra_hdrs) else "bearer"
        acct = RelayPoolAccount(
            channel_id=ch.id,
            owner_email=email,
            provider_type=body.provider_type,
            plan_tier=plan_tier,
            account_fingerprint=fp,
            label=label[:120],
            auth_scheme=scheme,
            access_token_enc=encrypt_text(access_tok),
            refresh_token_enc=encrypt_text(refresh_tok) if refresh_tok else "",
            token_url=token_url,
            token_expires_at=exp_at,
            extra_headers_json=extra_hdrs,
            proxy_id=pid,
            status="ACTIVE",
            weight=10,
            remaining_quota=100,
            max_concurrency=4,
            reputation_score=50,
            rpm_limit=20,
            rph_limit=185,
            rest_start_hour_utc=random.randint(0, 23),
            rest_duration_hours=4,
        )
        db.add(acct)
        added += 1

    db.commit()
    return {"added": added, "errors": errors}


class ProviderAcctPatch(BaseModel):
    status: str | None = Field(default=None, pattern=r"^(ACTIVE|DISABLED)$")
    label: str | None = Field(default=None, max_length=120)
    rpm_limit: int | None = Field(default=None, ge=1, le=120)
    rph_limit: int | None = Field(default=None, ge=10, le=2000)
    rest_start_hour_utc: int | None = Field(default=None, ge=-1, le=23)


@provider_router.patch("/provider/accounts/{account_id}")
def provider_update_account(
    account_id: int,
    body: ProviderAcctPatch,
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    email = user.email.strip().lower()
    acct = db.query(RelayPoolAccount).filter(RelayPoolAccount.id == account_id, RelayPoolAccount.owner_email == email).first()
    if acct is None:
        raise HTTPException(status_code=404, detail="托管账号不存在")
    if body.status is not None and acct.status != "BANNED":
        acct.status = body.status
    if body.label is not None:
        acct.label = body.label.strip()[:120]
    if body.rpm_limit is not None:
        acct.rpm_limit = body.rpm_limit
    if body.rph_limit is not None:
        acct.rph_limit = body.rph_limit
    if body.rest_start_hour_utc is not None:
        acct.rest_start_hour_utc = body.rest_start_hour_utc
    db.commit()
    return {"ok": True, "id": acct.id, "status": acct.status}


@provider_router.delete("/provider/accounts/{account_id}")
def provider_delete_account(
    account_id: int,
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    email = user.email.strip().lower()
    acct = db.query(RelayPoolAccount).filter(RelayPoolAccount.id == account_id, RelayPoolAccount.owner_email == email).first()
    if acct is None:
        raise HTTPException(status_code=404, detail="托管账号不存在")
    db.delete(acct)
    db.commit()
    return {"deleted": True, "id": account_id}


# ---------------------------------------------------------------------------
# 3. User Static Egress Proxy Registration with Speed Gate
# ---------------------------------------------------------------------------

class ProviderProxyCreate(BaseModel):
    name: str = Field(min_length=2, max_length=64)
    region: str = Field(default="", max_length=32)
    proxy_url: str = Field(min_length=8, max_length=512)
    max_accounts: int = Field(default=5, ge=1, le=50)
    skip_probe: bool = False


@provider_router.get("/provider/proxies")
def provider_list_proxies(
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    email = user.email.strip().lower()
    rows = (
        db.query(RelayPoolProxy)
        .filter((RelayPoolProxy.owner_email == email) | (RelayPoolProxy.owner_email == ""))
        .order_by(RelayPoolProxy.id.desc())
        .all()
    )
    return {
        "proxies": [
            {
                "id": p.id,
                "name": p.name,
                "region": p.region or "默认",
                "is_shared": not bool(p.owner_email),
                "max_accounts": p.max_accounts,
                "last_tcp_ms": int(p.last_tcp_ms or 0),
                "last_ttfb_ms": int(p.last_ttfb_ms or 0),
                "status": p.status,
            }
            for p in rows
        ]
    }


@provider_router.post("/provider/proxies")
async def provider_add_proxy(
    body: ProviderProxyCreate,
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    email = user.email.strip().lower()
    raw_url = body.proxy_url.strip()
    if not (raw_url.startswith("http://") or raw_url.startswith("https://") or raw_url.startswith("socks5://")):
        raise HTTPException(status_code=422, detail="代理地址必须以 http://、https:// 或 socks5:// 开头")

    tcp_ms, ttfb_ms = 0, 0
    if not body.skip_probe:
        probe = await account_pool.verify_proxy_quality(raw_url, max_tcp_ms=1000, max_ttfb_ms=2000)
        if not probe["ok"]:
            raise HTTPException(
                status_code=422,
                detail=f"代理测速未达标：{probe['detail']}（要求 TCP ≤ 1000ms，TTFB ≤ 2000ms）",
            )
        tcp_ms, ttfb_ms = int(probe["tcp_ms"]), int(probe["ttfb_ms"])

    unique_name = f"{body.name.strip()}-{email.split('@')[0][:8]}"[:96]
    if db.query(RelayPoolProxy).filter(RelayPoolProxy.name == unique_name).first():
        unique_name = f"{unique_name[:88]}-{random.randint(100, 999)}"
    px = RelayPoolProxy(
        name=unique_name,
        owner_email=email,
        region=body.region.strip()[:32],
        proxy_url_enc=encrypt_text(raw_url),
        max_accounts=body.max_accounts,
        last_tcp_ms=tcp_ms,
        last_ttfb_ms=ttfb_ms,
        status="ACTIVE",
    )
    db.add(px)
    db.commit()
    db.refresh(px)
    return {"id": px.id, "name": px.name, "tcp_ms": tcp_ms, "ttfb_ms": ttfb_ms, "status": px.status}


@provider_router.delete("/provider/proxies/{proxy_id}")
def provider_delete_proxy(
    proxy_id: int,
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    email = user.email.strip().lower()
    px = db.query(RelayPoolProxy).filter(RelayPoolProxy.id == proxy_id, RelayPoolProxy.owner_email == email).first()
    if px is None:
        raise HTTPException(status_code=404, detail="代理不存在或无权删除")
    db.delete(px)
    db.commit()
    return {"deleted": True, "id": proxy_id}


# ---------------------------------------------------------------------------
# 4. Provider Payouts: Instant Credit Transfer & External Withdrawal
# ---------------------------------------------------------------------------

class CreditTransferReq(BaseModel):
    amount_usd: float = Field(ge=1.0, le=100000.0)
    target_key_id: int | None = None


class WithdrawReq(BaseModel):
    amount_usd: float = Field(ge=1.0, le=100000.0)
    wallet_address: str = Field(min_length=8, max_length=160)
    network: str = Field(default="Solana-USDC", max_length=32)


@provider_router.get("/provider/payouts")
def provider_list_payouts(
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    email = user.email.strip().lower()
    rows = (
        db.query(RelayProviderPayout)
        .filter(RelayProviderPayout.owner_email == email)
        .order_by(RelayProviderPayout.id.desc())
        .limit(50)
        .all()
    )
    return {
        "payouts": [
            {
                "id": r.id,
                "payout_type": r.payout_type,
                "amount_usd": float(r.amount_usd),
                "wallet_address": r.wallet_address,
                "network": r.network,
                "status": r.status,
                "admin_note": r.admin_note,
                "created_at": r.created_at.isoformat() + "Z" if r.created_at else None,
                "processed_at": r.processed_at.isoformat() + "Z" if r.processed_at else None,
            }
            for r in rows
        ]
    }


@provider_router.post("/provider/payouts/transfer-credit")
def provider_transfer_to_credit(
    body: CreditTransferReq,
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Instantly convert provider earnings into the user's own API key credit balance."""
    email = user.email.strip().lower()
    amt = Decimal(str(body.amount_usd)).quantize(Decimal("0.000001"))
    _, _, avail = _provider_balance(db, email)
    if amt < _MIN_PAYOUT_USD or amt > avail:
        raise HTTPException(status_code=400, detail=f"可用收益余额不足（当前可用 ${avail:.2f}，最低转出 $1.00）")

    q = db.query(RelayApiKey).filter(RelayApiKey.owner_email == email, RelayApiKey.status == "ACTIVE")
    key = q.filter(RelayApiKey.id == body.target_key_id).first() if body.target_key_id else q.order_by(RelayApiKey.id.asc()).first()
    if key is None:
        raise HTTPException(status_code=400, detail="请先在「密钥管理」创建一个有效的 API Key 再转入额度")

    key.credit_limit_usd = (Decimal(key.credit_limit_usd or 0) + amt).quantize(Decimal("0.000001"))
    payout = RelayProviderPayout(
        owner_email=email,
        payout_type="credit_transfer",
        amount_usd=amt,
        wallet_address=f"key:{key.key_prefix}",
        network="MOLIPLY-CREDIT",
        target_key_id=key.id,
        status="PAID",
        admin_note="系统自动瞬时转入 API 消费额度",
        processed_at=utcnow(),
    )
    db.add(payout)
    db.commit()
    return {"ok": True, "payout_id": payout.id, "transferred_usd": float(amt), "key_prefix": key.key_prefix}


@provider_router.post("/provider/payouts/withdraw")
def provider_request_withdraw(
    body: WithdrawReq,
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    email = user.email.strip().lower()
    amt = Decimal(str(body.amount_usd)).quantize(Decimal("0.000001"))
    _, _, avail = _provider_balance(db, email)
    if amt < _MIN_PAYOUT_USD or amt > avail:
        raise HTTPException(status_code=400, detail=f"可用收益余额不足（当前可用 ${avail:.2f}，最低提现 $1.00）")

    payout = RelayProviderPayout(
        owner_email=email,
        payout_type="withdraw",
        amount_usd=amt,
        wallet_address=body.wallet_address.strip()[:160],
        network=body.network.strip()[:32],
        status="PENDING",
    )
    db.add(payout)
    db.commit()
    db.refresh(payout)
    send_ops_alert(
        "收到新的号主收益提现申请",
        f"用户 `{email}` 申请提现 **${amt:.2f}** ({payout.network}) 至 `{payout.wallet_address}`，请前往管理后台审核打款。",
        severity="info",
        dedup_key=f"relay:payout:{payout.id}",
        cooldown_seconds=60,
    )
    return {"ok": True, "payout_id": payout.id, "status": payout.status}


# ---------------------------------------------------------------------------
# 5. Admin Payout Review Queue
# ---------------------------------------------------------------------------

class AdminPayoutAction(BaseModel):
    status: str = Field(pattern=r"^(PAID|REJECTED)$")
    admin_note: str = Field(default="", max_length=240)


@provider_admin_router.get("/provider-payouts")
def admin_list_provider_payouts(db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.query(RelayProviderPayout).order_by(RelayProviderPayout.id.desc()).limit(100).all()
    return {
        "payouts": [
            {
                "id": r.id,
                "owner_email": r.owner_email,
                "payout_type": r.payout_type,
                "amount_usd": float(r.amount_usd),
                "wallet_address": r.wallet_address,
                "network": r.network,
                "status": r.status,
                "admin_note": r.admin_note,
                "created_at": r.created_at.isoformat() + "Z" if r.created_at else None,
                "processed_at": r.processed_at.isoformat() + "Z" if r.processed_at else None,
            }
            for r in rows
        ]
    }


@provider_admin_router.post("/provider-payouts/{payout_id}/process")
def admin_process_provider_payout(
    payout_id: int,
    body: AdminPayoutAction,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    p = db.get(RelayProviderPayout, payout_id)
    if p is None:
        raise HTTPException(status_code=404, detail="提现记录不存在")
    if p.status != "PENDING":
        raise HTTPException(status_code=409, detail="该提现记录已处理")
    p.status = body.status
    p.admin_note = body.admin_note.strip()[:240]
    p.processed_at = utcnow()
    db.add(
        RelayAdminAuditLog(
            actor="admin",
            action=f"provider_payout_{body.status.lower()}",
            target_type="provider_payout",
            target_id=str(p.id),
            detail_json={"owner_email": p.owner_email, "amount_usd": float(p.amount_usd), "note": p.admin_note},
        )
    )
    db.commit()
    return {"ok": True, "id": p.id, "status": p.status}


@provider_admin_router.get("/audit-logs")
def admin_list_audit_logs(limit: int = 100, db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = (
        db.query(RelayAdminAuditLog)
        .order_by(RelayAdminAuditLog.id.desc())
        .limit(max(1, min(500, int(limit))))
        .all()
    )
    return {
        "logs": [
            {
                "id": r.id,
                "actor": r.actor,
                "action": r.action,
                "target_type": r.target_type,
                "target_id": r.target_id,
                "detail": r.detail_json or {},
                "created_at": r.created_at.isoformat() + "Z" if r.created_at else None,
            }
            for r in rows
        ]
    }
