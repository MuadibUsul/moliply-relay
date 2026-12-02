"""Admin control plane & moliply.shop Storefront Internal Bridge for moliply.com."""

from __future__ import annotations

import hmac
import json
import secrets
import time
from datetime import timedelta
from decimal import Decimal
from typing import Any
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.auth_routes import require_admin
from app.config import settings
from app.crypto import create_jwt, encrypt_text, hash_password
from app.database import SessionLocal, get_db
from app.engine import accounting, adapters, credentials, patrol, reconcile, risk, router as ch_router
from app.models import RelayApiKey, RelayChannel, RelayGroup, RelayReconciliationReport, RelayUsageLog, RelayUser, utcnow

admin_router = APIRouter(prefix="/api/v1/admin/relay", tags=["admin"], dependencies=[Depends(require_admin)])
bridge_router = APIRouter(prefix="/internal", tags=["storefront-bridge"])


def _require_internal_secret(x_relay_internal_secret: str | None = Header(default=None)) -> None:
    expected = settings.relay_internal_secret.strip()
    if not expected or not x_relay_internal_secret or not hmac.compare_digest(x_relay_internal_secret, expected):
        raise HTTPException(status_code=401, detail="invalid internal bridge secret")


class ChannelCreate(BaseModel):
    name: str = Field(min_length=2, max_length=96)
    protocol: str = Field(pattern=r"^(anthropic|openai|gemini)$")
    auth_type: str = Field(default="api_key", pattern=r"^(api_key|oauth_token|cce_pool)$")
    base_url: str = Field(min_length=8, max_length=256)
    api_key: str = Field(default="")
    credentials: dict[str, Any] = Field(default_factory=dict)
    proxy_url: str = Field(default="")
    models: list[str] = Field(default_factory=lambda: ["*"])
    model_map: dict[str, str] = Field(default_factory=dict)
    group_slug: str = Field(default="default", max_length=48)
    allowed_groups: list[str] = Field(default_factory=lambda: ["default", "official-high-stability", "enterprise"])
    weight: int = Field(default=10, ge=1, le=1000)
    priority: int = Field(default=10, ge=1, le=100)
    max_concurrency: int = Field(default=10, ge=1, le=500)
    rpm_limit: int = Field(default=120, ge=0, le=10000)
    sticky_ttl_seconds: int = Field(default=300, ge=0, le=3600)
    first_byte_timeout_sec: int = Field(default=15, ge=1, le=120)
    health_check_enabled: bool = Field(default=True)
    cost_multiplier: float = Field(default=1.0, ge=0.0, le=10.0)


class GroupUpsert(BaseModel):
    slug: str = Field(min_length=2, max_length=48, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    name: str = Field(min_length=2, max_length=96)
    price_multiplier: float = Field(default=1.0, gt=0.0, le=20.0)
    rpm_limit: int = Field(default=600, ge=1, le=100000)
    tpm_limit: int = Field(default=1_000_000, ge=1000, le=1_000_000_000)
    max_concurrency: int = Field(default=100, ge=1, le=10000)
    fallback_group: str | None = Field(default=None, max_length=48)
    description: str = Field(default="", max_length=256)


class KeyCreate(BaseModel):
    label: str = Field(default="", max_length=120)
    owner_email: str = Field(default="", max_length=160)
    order_no: str = Field(default="", max_length=64)
    group_slug: str = Field(default="", max_length=48)
    credit_limit_usd: float = Field(gt=0.0, le=100000.0)
    rpm_limit: int = Field(default=60, ge=1, le=10000)
    tpm_limit: int = Field(default=150_000, ge=1000, le=100_000_000)
    allowed_protocols: list[str] | None = None
    allowed_models: list[str] | None = None
    valid_days: int | None = Field(default=None, ge=1, le=3650)
    delivery_mode: str = Field(default="auto_topup", pattern=r"^(auto_topup|new_key)$")


class SsoTicketRequest(BaseModel):
    email: str = Field(min_length=3, max_length=160)
    next_path: str = Field(default="/workspace", max_length=120)


class KeyTopup(BaseModel):
    add_usd: float = Field(gt=0.0, le=100000.0)


def _ser_ch(ch: RelayChannel) -> dict[str, Any]:
    return {
        "id": ch.id,
        "name": ch.name,
        "protocol": ch.protocol,
        "auth_type": ch.auth_type,
        "base_url": ch.base_url,
        "has_proxy": bool(ch.proxy_url_enc),
        "models": ch.models_json or [],
        "group_slug": ch.group_slug or "default",
        "allowed_groups": ch.allowed_groups_json or [],
        "weight": ch.weight,
        "priority": ch.priority,
        "max_concurrency": ch.max_concurrency,
        "inflight": ch_router.channel_inflight_count(ch.id),
        "rpm_limit": ch.rpm_limit,
        "first_byte_timeout_sec": ch.first_byte_timeout_sec,
        "cost_multiplier": float(ch.cost_multiplier),
        "status": ch.status,
        "consecutive_failures": ch.consecutive_failures,
        "last_checked_at": ch.last_checked_at.isoformat() + "Z" if ch.last_checked_at else None,
        "last_error": ch.last_error,
    }


def _ser_key(k: RelayApiKey) -> dict[str, Any]:
    rem = max(Decimal("0"), Decimal(k.credit_limit_usd) - Decimal(k.used_usd))
    return {
        "id": k.id,
        "key_prefix": k.key_prefix,
        "label": k.label,
        "owner_email": k.owner_email,
        "order_no": k.order_no,
        "group_slug": k.group_slug or "",
        "credit_limit_usd": float(k.credit_limit_usd),
        "used_usd": float(k.used_usd),
        "reserved_usd": float(k.reserved_usd),
        "remaining_usd": float(rem),
        "rpm_limit": k.rpm_limit,
        "tpm_limit": k.tpm_limit,
        "status": k.status,
        "created_at": k.created_at.isoformat(),
    }


@admin_router.get("/overview")
def overview(db: Session = Depends(get_db)) -> dict[str, Any]:
    since = utcnow() - timedelta(hours=24)
    channels = db.query(RelayChannel).all()
    agg = (
        db.query(
            func.count(RelayUsageLog.id),
            func.coalesce(func.sum(RelayUsageLog.cost_usd), 0),
            func.coalesce(func.sum(RelayUsageLog.upstream_cost_usd), 0),
            func.coalesce(func.avg(RelayUsageLog.ttft_ms), 0),
            func.coalesce(func.sum(RelayUsageLog.cache_read_tokens), 0),
        )
        .filter(RelayUsageLog.created_at >= since)
        .first()
    )
    rev = float(agg[1] or 0) if agg else 0.0
    cost = float(agg[2] or 0) if agg else 0.0
    return {
        "channels_total": len(channels),
        "channels_active": sum(1 for c in channels if c.status == "ACTIVE"),
        "channels_circuit_open": sum(1 for c in channels if c.status == "CIRCUIT_OPEN"),
        "channels_subscription": sum(1 for c in channels if c.auth_type in {"oauth_token", "cce_pool"}),
        "keys_total": int(db.query(func.count(RelayApiKey.id)).scalar() or 0),
        "keys_active": int(db.query(func.count(RelayApiKey.id)).filter(RelayApiKey.status == "ACTIVE").scalar() or 0),
        "requests_24h": int(agg[0] or 0) if agg else 0,
        "revenue_usd_24h": round(rev, 4),
        "upstream_cost_usd_24h": round(cost, 4),
        "gross_profit_usd_24h": round(rev - cost, 4),
        "avg_ttft_ms_24h": int(agg[3] or 0) if agg else 0,
        "cache_read_tokens_24h": int(agg[4] or 0) if agg else 0,
    }


@admin_router.get("/channels")
def list_channels(db: Session = Depends(get_db)) -> dict[str, Any]:
    return {"channels": [_ser_ch(r) for r in db.query(RelayChannel).order_by(RelayChannel.priority.asc(), RelayChannel.id.asc()).all()]}


@admin_router.post("/channels", status_code=201)
def create_channel(body: ChannelCreate, db: Session = Depends(get_db)) -> dict[str, Any]:
    if db.query(RelayChannel).filter(RelayChannel.name == body.name.strip()).first():
        raise HTTPException(status_code=409, detail="渠道名称已存在")
    ch = RelayChannel(
        name=body.name.strip(),
        protocol=body.protocol,
        auth_type=body.auth_type,
        base_url=body.base_url.strip().rstrip("/"),
        api_key_enc=encrypt_text(body.api_key.strip()) if body.api_key.strip() else "",
        credentials_enc=encrypt_text(json.dumps(body.credentials)) if body.credentials else "",
        proxy_url_enc=encrypt_text(body.proxy_url.strip()) if body.proxy_url.strip() else "",
        models_json=body.models or ["*"],
        model_map_json=body.model_map or {},
        group_slug=body.group_slug.strip().lower() or "default",
        allowed_groups_json=body.allowed_groups or [body.group_slug.strip().lower() or "default"],
        weight=body.weight,
        priority=body.priority,
        max_concurrency=body.max_concurrency,
        rpm_limit=body.rpm_limit,
        sticky_ttl_seconds=body.sticky_ttl_seconds,
        first_byte_timeout_sec=body.first_byte_timeout_sec,
        health_check_enabled=body.health_check_enabled,
        cost_multiplier=Decimal(str(body.cost_multiplier)).quantize(Decimal("0.0001")),
        status="ACTIVE",
    )
    db.add(ch)
    db.commit()
    db.refresh(ch)
    return {"channel": _ser_ch(ch)}


@admin_router.post("/channels/{channel_id}/test")
async def test_channel(channel_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    ch = db.get(RelayChannel, channel_id)
    if not ch:
        raise HTTPException(status_code=404, detail="渠道不存在")
    t0 = time.monotonic()
    try:
        cred = await credentials.resolve_channel_credential(db, ch)
    except credentials.CredentialError as exc:
        return {"ok": False, "latency_ms": 0, "detail": str(exc)}
    probe = "/v1/models" if ch.protocol in {"openai", "anthropic"} else "/v1beta/models"
    url = ch.base_url.rstrip("/") + (probe[3:] if ch.base_url.rstrip("/").endswith("/v1") and probe.startswith("/v1/") else probe)
    headers = adapters.build_upstream_headers({"Accept": "application/json"}, cred)
    if ch.protocol == "anthropic":
        headers.setdefault("anthropic-version", "2023-06-01")
    try:
        async with httpx.AsyncClient(proxy=cred.proxy_url, timeout=12.0) as client:
            resp = await client.get(url, headers=headers)
        return {"ok": resp.status_code < 400, "status_code": resp.status_code, "latency_ms": int((time.monotonic() - t0) * 1000)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "latency_ms": int((time.monotonic() - t0) * 1000), "detail": str(exc)[:160]}


@admin_router.post("/channels/{channel_id}/reset-circuit")
def reset_circuit(channel_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    ch = db.get(RelayChannel, channel_id)
    if not ch:
        raise HTTPException(status_code=404, detail="渠道不存在")
    ch.status = "ACTIVE"
    ch.consecutive_failures = 0
    ch.cooldown_until = None
    ch.last_error = ""
    db.add(ch)
    db.commit()
    return {"ok": True}


@admin_router.delete("/channels/{channel_id}")
def delete_channel(channel_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    ch = db.get(RelayChannel, channel_id)
    if not ch:
        raise HTTPException(status_code=404, detail="渠道不存在")
    db.delete(ch)
    db.commit()
    return {"deleted": channel_id}


@admin_router.get("/keys")
def list_keys(db: Session = Depends(get_db)) -> dict[str, Any]:
    return {"keys": [_ser_key(k) for k in db.query(RelayApiKey).order_by(RelayApiKey.id.desc()).limit(200).all()]}


@admin_router.post("/keys", status_code=201)
def create_key(body: KeyCreate, db: Session = Depends(get_db)) -> dict[str, Any]:
    row, plaintext = accounting.issue_relay_key(
        db,
        credit_limit_usd=body.credit_limit_usd,
        label=body.label,
        owner_email=body.owner_email,
        order_no=body.order_no,
        group_slug=body.group_slug,
        rpm_limit=body.rpm_limit,
        tpm_limit=body.tpm_limit,
        allowed_protocols=body.allowed_protocols,
        allowed_models=body.allowed_models,
        valid_days=body.valid_days,
    )
    db.commit()
    return {"key": _ser_key(row), "plaintext_key": plaintext}


@admin_router.get("/groups")
def list_groups(db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.query(RelayGroup).order_by(RelayGroup.slug.asc()).all()
    return {
        "groups": [
            {
                "slug": g.slug,
                "name": g.name,
                "price_multiplier": float(g.price_multiplier),
                "rpm_limit": g.rpm_limit,
                "tpm_limit": g.tpm_limit,
                "max_concurrency": g.max_concurrency,
                "fallback_group": g.fallback_group,
                "description": g.description,
            }
            for g in rows
        ]
    }


@admin_router.post("/groups")
def upsert_group(body: GroupUpsert, db: Session = Depends(get_db)) -> dict[str, Any]:
    slug = body.slug.strip().lower()
    grp = db.get(RelayGroup, slug)
    if grp is None:
        grp = RelayGroup(slug=slug, name=body.name.strip())
    grp.name = body.name.strip()
    grp.price_multiplier = Decimal(str(body.price_multiplier)).quantize(Decimal("0.0001"))
    grp.rpm_limit = body.rpm_limit
    grp.tpm_limit = body.tpm_limit
    grp.max_concurrency = body.max_concurrency
    grp.fallback_group = (body.fallback_group or "").strip().lower() or None
    grp.description = body.description.strip()
    db.add(grp)
    db.commit()
    return {"group": {"slug": grp.slug, "price_multiplier": float(grp.price_multiplier), "rpm_limit": grp.rpm_limit, "tpm_limit": grp.tpm_limit}}


@admin_router.post("/users/{email}/group")
def assign_user_group(email: str, payload: dict[str, Any], db: Session = Depends(get_db)) -> dict[str, Any]:
    slug = str(payload.get("group_slug") or "default").strip().lower()
    if db.get(RelayGroup, slug) is None:
        raise HTTPException(status_code=404, detail=f"分组 {slug} 不存在")
    user = db.query(RelayUser).filter(RelayUser.email == email.strip().lower()).first()
    if user is None:
        raise HTTPException(status_code=404, detail="用户不存在")
    user.group_slug = slug
    db.add(user)
    db.commit()
    return {"email": user.email, "group_slug": user.group_slug}


@admin_router.post("/patrol/run")
async def trigger_patrol() -> dict[str, Any]:
    return await patrol.run_patrol_cycle_once(SessionLocal)


@admin_router.post("/keys/{key_id}/unfreeze")
def unfreeze(key_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    if not accounting.unfreeze_key(db, key_id):
        raise HTTPException(status_code=404, detail="Key 未处于风控冻结状态")
    return {"unfrozen": key_id}


@admin_router.get("/risk-policy")
def get_risk_policy_route(db: Session = Depends(get_db)) -> dict[str, Any]:
    return risk.get_risk_policy(db)


@admin_router.post("/risk-policy")
def update_risk_policy_route(payload: dict[str, Any], db: Session = Depends(get_db)) -> dict[str, Any]:
    cur = risk.get_risk_policy(db)
    return risk.save_risk_policy(
        db,
        spend_5m_usd=float(payload.get("spend_5m_usd", cur["spend_5m_usd"])),
        spend_1h_usd=float(payload.get("spend_1h_usd", cur["spend_1h_usd"])),
        auto_freeze_enabled=bool(payload.get("auto_freeze_enabled", cur["auto_freeze_enabled"])),
    )


@admin_router.post("/reconcile/run")
def trigger_reconcile(payload: dict[str, Any] | None = None, db: Session = Depends(get_db)) -> dict[str, Any]:
    body = payload or {}
    return reconcile.run_reconciliation(
        db,
        window_hours=int(body.get("window_hours") or 24),
        report_date=str(body.get("report_date") or "").strip() or None,
    )


@admin_router.get("/reconcile/reports")
def list_reconcile_reports(db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.query(RelayReconciliationReport).order_by(RelayReconciliationReport.id.desc()).limit(30).all()
    return {
        "reports": [
            {
                "id": r.id,
                "report_date": r.report_date,
                "status": r.status,
                "total_requests": r.total_requests,
                "downstream_billed_usd": float(r.downstream_billed_usd),
                "upstream_estimated_usd": float(r.upstream_estimated_usd),
                "gross_profit_usd": float(r.gross_profit_usd),
                "anomalies": r.anomalies_json or [],
                "created_at": r.created_at.isoformat() + "Z",
            }
            for r in rows
        ]
    }


@admin_router.post("/keys/{key_id}/topup")
def topup(key_id: int, body: KeyTopup, db: Session = Depends(get_db)) -> dict[str, Any]:
    row = accounting.topup_key(db, key_id, body.add_usd)
    if row is None:
        raise HTTPException(status_code=404, detail="Key 不存在")
    return {"key": _ser_key(row)}


@admin_router.post("/keys/{key_id}/revoke")
def revoke(key_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    if not accounting.revoke_key(db, key_id):
        raise HTTPException(status_code=404, detail="Key 不存在")
    return {"revoked": key_id}


@admin_router.get("/logs")
def list_recent_logs(limit: int = Query(default=40, ge=1, le=200), db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.query(RelayUsageLog).order_by(RelayUsageLog.id.desc()).limit(limit).all()
    return {
        "logs": [
            {
                "id": r.id,
                "api_key_id": r.api_key_id,
                "channel_id": r.channel_id,
                "group_slug": r.group_slug or "default",
                "protocol": r.protocol,
                "model": r.model,
                "is_stream": r.is_stream,
                "status_code": r.status_code,
                "input_tokens": r.input_tokens,
                "output_tokens": r.output_tokens,
                "cache_read_tokens": r.cache_read_tokens,
                "cost_usd": float(r.cost_usd),
                "upstream_cost_usd": float(r.upstream_cost_usd),
                "ttft_ms": r.ttft_ms,
                "billing_source": r.billing_source or "upstream_exact",
                "created_at": r.created_at.isoformat() + "Z",
            }
            for r in rows
        ]
    }


# --- Storefront Bridge (moliply.shop -> moliply.com) -----------------------

@bridge_router.post("/keys/mint", status_code=201, dependencies=[Depends(_require_internal_secret)])
def bridge_mint_key(body: KeyCreate, db: Session = Depends(get_db)) -> dict[str, Any]:
    normalized_email = (body.owner_email or "").strip().lower()
    if normalized_email and "@" in normalized_email:
        user = db.query(RelayUser).filter(RelayUser.email == normalized_email).first()
        if user is None:
            user = RelayUser(
                email=normalized_email,
                password_hash=hash_password(secrets.token_urlsafe(24)),
                oauth_provider="shop_sso",
            )
            db.add(user)
            db.flush()

    if body.delivery_mode == "auto_topup" and normalized_email:
        existing = (
            db.query(RelayApiKey)
            .filter(
                RelayApiKey.owner_email == normalized_email,
                RelayApiKey.status.in_(["ACTIVE", "EXHAUSTED"]),
            )
            .order_by(RelayApiKey.id.asc())
            .first()
        )
        if existing is not None:
            added = Decimal(str(body.credit_limit_usd)).quantize(Decimal("0.01"))
            updated = accounting.topup_key(db, existing.id, added) or existing
            if body.valid_days and updated.expires_at is not None:
                base_exp = max(updated.expires_at, utcnow())
                updated.expires_at = base_exp + timedelta(days=body.valid_days)
                db.add(updated)
                db.commit()
            rem = max(Decimal("0"), Decimal(updated.credit_limit_usd) - Decimal(updated.used_usd))
            return {
                "key_id": updated.id,
                "key_prefix": updated.key_prefix,
                "plaintext_key": "",
                "topped_up_existing": True,
                "added_usd": float(added),
                "remaining_usd": float(rem),
                "delivery_text": accounting.format_topup_delivery_payload(
                    updated.key_prefix,
                    added_usd=added,
                    total_remaining_usd=rem,
                    api_base=settings.public_base_url,
                ),
            }

    row, plaintext = accounting.issue_relay_key(
        db,
        credit_limit_usd=body.credit_limit_usd,
        label=body.label,
        owner_email=normalized_email,
        order_no=body.order_no,
        group_slug=body.group_slug,
        rpm_limit=body.rpm_limit,
        tpm_limit=body.tpm_limit,
        valid_days=body.valid_days,
    )
    db.commit()
    return {
        "key_id": row.id,
        "key_prefix": row.key_prefix,
        "plaintext_key": plaintext,
        "topped_up_existing": False,
        "added_usd": float(row.credit_limit_usd),
        "remaining_usd": float(row.credit_limit_usd),
        "delivery_text": accounting.format_delivery_payload(
            plaintext,
            credit_usd=row.credit_limit_usd,
            api_base=settings.public_base_url,
        ),
    }


@bridge_router.get("/keys/by-email", dependencies=[Depends(_require_internal_secret)])
def bridge_keys_by_email(email: str = Query(min_length=3, max_length=160), db: Session = Depends(get_db)) -> dict[str, Any]:
    normalized = email.strip().lower()
    keys = db.query(RelayApiKey).filter(RelayApiKey.owner_email == normalized).order_by(RelayApiKey.id.desc()).all()
    key_ids = [k.id for k in keys]
    logs = (
        db.query(RelayUsageLog).filter(RelayUsageLog.api_key_id.in_(key_ids)).order_by(RelayUsageLog.id.desc()).limit(20).all()
        if key_ids
        else []
    )
    return {
        "api_base": settings.public_base_url.rstrip("/"),
        "keys": [
            {
                "id": k.id,
                "key_prefix": k.key_prefix,
                "label": k.label,
                "order_no": k.order_no,
                "credit_limit_usd": float(k.credit_limit_usd),
                "used_usd": float(k.used_usd),
                "remaining_usd": float(max(Decimal("0"), Decimal(k.credit_limit_usd) - Decimal(k.used_usd))),
                "rpm_limit": k.rpm_limit,
                "status": k.status,
                "expires_at": k.expires_at.isoformat() + "Z" if k.expires_at else None,
                "created_at": k.created_at.isoformat() + "Z",
            }
            for k in keys
        ],
        "recent_logs": [
            {
                "id": r.id,
                "model": r.model,
                "protocol": r.protocol,
                "input_tokens": r.input_tokens,
                "output_tokens": r.output_tokens,
                "cache_read_tokens": r.cache_read_tokens,
                "cost_usd": float(r.cost_usd),
                "ttft_ms": r.ttft_ms,
                "status_code": r.status_code,
                "created_at": r.created_at.isoformat() + "Z",
            }
            for r in logs
        ],
    }


@bridge_router.post("/sso/mint-ticket", dependencies=[Depends(_require_internal_secret)])
def bridge_mint_sso_ticket(body: SsoTicketRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    email = body.email.strip().lower()
    if "@" not in email:
        raise HTTPException(status_code=400, detail="invalid email")
    user = db.query(RelayUser).filter(RelayUser.email == email).first()
    if user is None:
        user = RelayUser(
            email=email,
            password_hash=hash_password(secrets.token_urlsafe(24)),
            oauth_provider="shop_sso",
            last_login_at=utcnow(),
        )
    else:
        if user.status != "ACTIVE":
            raise HTTPException(status_code=403, detail="账户已被风控限制登录")
        user.last_login_at = utcnow()
    db.add(user)
    db.commit()
    jwt_tok, ttl = create_jwt(user.email, role="user")
    base = settings.public_base_url.rstrip("/")
    next_path = body.next_path if body.next_path.startswith("/") else "/workspace"
    url = f"{base}{next_path}#oauth_token={quote(jwt_tok)}&oauth_email={quote(user.email)}"
    return {"url": url, "token": jwt_tok, "expires_in": ttl, "email": user.email}


@bridge_router.post("/sso/mint-admin-ticket", dependencies=[Depends(_require_internal_secret)])
def bridge_mint_admin_sso_ticket() -> dict[str, Any]:
    jwt_tok, ttl = create_jwt(settings.admin_username, role="admin", ttl_seconds=43200)
    base = settings.public_base_url.rstrip("/")
    url = f"{base}/admin#admin_token={quote(jwt_tok)}"
    return {"url": url, "token": jwt_tok, "expires_in": ttl}


@bridge_router.post("/keys/revoke-by-order/{order_no}", dependencies=[Depends(_require_internal_secret)])
def bridge_revoke_by_order(order_no: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    count = accounting.revoke_keys_by_order(db, order_no)
    db.commit()
    return {"order_no": order_no, "revoked_count": count}
