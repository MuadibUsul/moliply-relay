"""Admin control plane & moliply.shop Storefront Internal Bridge for moliply.com."""

from __future__ import annotations

import hmac
import json
import time
from datetime import timedelta
from decimal import Decimal
from typing import Any

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.auth_routes import require_admin
from app.config import settings
from app.crypto import encrypt_text
from app.database import get_db
from app.engine import accounting, adapters, credentials, router as ch_router
from app.models import RelayApiKey, RelayChannel, RelayUsageLog, utcnow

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
    weight: int = Field(default=10, ge=1, le=1000)
    priority: int = Field(default=10, ge=1, le=100)
    max_concurrency: int = Field(default=10, ge=1, le=500)
    rpm_limit: int = Field(default=120, ge=0, le=10000)
    sticky_ttl_seconds: int = Field(default=300, ge=0, le=3600)
    cost_multiplier: float = Field(default=1.0, ge=0.0, le=10.0)


class KeyCreate(BaseModel):
    label: str = Field(default="", max_length=120)
    owner_email: str = Field(default="", max_length=160)
    order_no: str = Field(default="", max_length=64)
    credit_limit_usd: float = Field(gt=0.0, le=100000.0)
    rpm_limit: int = Field(default=60, ge=1, le=10000)
    valid_days: int | None = Field(default=None, ge=1, le=3650)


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
        "weight": ch.weight,
        "priority": ch.priority,
        "max_concurrency": ch.max_concurrency,
        "inflight": ch_router.channel_inflight_count(ch.id),
        "rpm_limit": ch.rpm_limit,
        "cost_multiplier": float(ch.cost_multiplier),
        "status": ch.status,
        "consecutive_failures": ch.consecutive_failures,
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
        "credit_limit_usd": float(k.credit_limit_usd),
        "used_usd": float(k.used_usd),
        "remaining_usd": float(rem),
        "rpm_limit": k.rpm_limit,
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
        weight=body.weight,
        priority=body.priority,
        max_concurrency=body.max_concurrency,
        rpm_limit=body.rpm_limit,
        sticky_ttl_seconds=body.sticky_ttl_seconds,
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
        rpm_limit=body.rpm_limit,
        valid_days=body.valid_days,
    )
    db.commit()
    return {"key": _ser_key(row), "plaintext_key": plaintext}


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


# --- Storefront Bridge (moliply.shop -> moliply.com) -----------------------

@bridge_router.post("/keys/mint", status_code=201, dependencies=[Depends(_require_internal_secret)])
def bridge_mint_key(body: KeyCreate, db: Session = Depends(get_db)) -> dict[str, Any]:
    row, plaintext = accounting.issue_relay_key(
        db,
        credit_limit_usd=body.credit_limit_usd,
        label=body.label,
        owner_email=body.owner_email,
        order_no=body.order_no,
        rpm_limit=body.rpm_limit,
        valid_days=body.valid_days,
    )
    db.commit()
    return {
        "key_id": row.id,
        "key_prefix": row.key_prefix,
        "plaintext_key": plaintext,
        "delivery_text": accounting.format_delivery_payload(
            plaintext,
            credit_usd=row.credit_limit_usd,
            api_base=settings.public_base_url,
        ),
    }


@bridge_router.post("/keys/revoke-by-order/{order_no}", dependencies=[Depends(_require_internal_secret)])
def bridge_revoke_by_order(order_no: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    count = accounting.revoke_keys_by_order(db, order_no)
    db.commit()
    return {"order_no": order_no, "revoked_count": count}
