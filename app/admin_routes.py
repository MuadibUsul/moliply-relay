"""Admin control plane & moliply.shop Storefront Internal Bridge for moliply.com."""

from __future__ import annotations

import asyncio
from datetime import date, timedelta
from decimal import Decimal, InvalidOperation
import hashlib
import hmac
import json
import re
import secrets
import uuid
from typing import Annotated, Any, Literal
from urllib.parse import quote, urlsplit
from uuid import UUID

import httpx
from cryptography.exceptions import InvalidTag
from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints, field_validator
from sqlalchemy import func, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.alerts import send_ops_alert
from app.auth_routes import get_new_user_trial_usd, require_admin, set_new_user_trial_usd
from app import billing_routes
from app.billing_routes import wise_checkout_link
from app.config import settings
from app.crypto import create_jwt, decrypt_text, encrypt_text, hash_password
from app.database import SessionLocal, get_db
from app import email_service
from app.engine import (
    account_pool, accounting, adapters, credentials, model_discovery, operator_analytics, patrol, pricing, reconcile, risk, router as ch_router,
    subscription_accounts, subscription_pool,
)
from app.engine.state_store import state_store
from app.models import (
    RelayApiKey,
    RelayChannel,
    RelayGroup,
    RelayModelPrice,
    RelayOperatingExpense,
    RelayPoolAccount,
    RelayPoolProxy,
    RelayRedeemCode,
    RelayReconciliationReport,
    RelaySubscriptionAccount,
    RelayTopupOrder,
    RelayUsageLog,
    RelayUser,
    utcnow,
)

class _AdminRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()
        if not self.path.startswith("/api/v1/admin/relay/channels"):
            return handler

        async def redact_validation_input(request: Request):
            try:
                return await handler(request)
            except RequestValidationError as exc:
                # Error inputs and nested map keys may contain submitted secrets.
                detail = [
                    {"loc": error["loc"][:2], "msg": error["msg"], "type": error["type"]}
                    for error in exc.errors()
                ]
                raise HTTPException(status_code=422, detail=detail) from None

        return redact_validation_input


admin_router = APIRouter(
    prefix="/api/v1/admin/relay", tags=["admin"], dependencies=[Depends(require_admin)], route_class=_AdminRoute
)
bridge_router = APIRouter(prefix="/internal", tags=["storefront-bridge"])
_SUBSCRIPTION_REAUTH_STATES = frozenset({"AUTH_EXPIRED", "DISABLED_BANNED"})


def _require_internal_secret(x_relay_internal_secret: str | None = Header(default=None)) -> None:
    expected = settings.relay_internal_secret.strip()
    if not expected or not x_relay_internal_secret or not hmac.compare_digest(x_relay_internal_secret, expected):
        raise HTTPException(status_code=401, detail="invalid internal bridge secret")


class ChannelCreate(BaseModel):
    name: str = Field(min_length=2, max_length=96)
    protocol: str = Field(pattern=r"^(anthropic|openai|gemini)$")
    auth_type: str = Field(default="api_key", pattern=r"^(api_key|oauth_token|cce_pool|gcp_service_account|account_pool)$")
    base_url: str = Field(min_length=8, max_length=256)
    api_key: str = Field(default="")
    credentials: dict[str, Any] = Field(default_factory=dict)
    proxy_url: str = Field(default="")
    pool_tag: str = Field(default="", max_length=64)
    models: list[str] = Field(default_factory=lambda: ["*"])
    model_map: dict[str, str] = Field(default_factory=dict)
    request_paths: list[str] = Field(default_factory=list)
    group_slug: str = Field(default="default", max_length=48)
    allowed_groups: list[str] = Field(default_factory=list)
    weight: int = Field(default=10, ge=1, le=1000)
    priority: int = Field(default=10, ge=1, le=100)
    max_concurrency: int = Field(default=10, ge=1, le=500)
    rpm_limit: int = Field(default=120, ge=0, le=10000)
    sticky_ttl_seconds: int = Field(default=300, ge=0, le=3600)
    first_byte_timeout_sec: int = Field(default=15, ge=1, le=120)
    health_check_enabled: bool = Field(default=True)
    cost_multiplier: float = Field(default=1.0, ge=0.0, le=10.0)
    budget_limit_usd: float = Field(default=0.0, ge=0.0, le=1_000_000.0)
    daily_budget_usd: float = Field(default=0.0, ge=0.0, le=100_000.0)


class ChannelBatchCreate(BaseModel):
    name_prefix: str = Field(min_length=2, max_length=64)
    pool_tag: str = Field(default="", max_length=64)
    protocol: str = Field(pattern=r"^(anthropic|openai|gemini)$")
    auth_type: str = Field(default="api_key", pattern=r"^(api_key|gcp_service_account|oauth_token)$")
    base_url: str = Field(min_length=8, max_length=256)
    keys: list[Annotated[str, StringConstraints(max_length=32768)]] = Field(default_factory=list, max_length=500)
    credentials_list: list[dict[str, Any]] = Field(default_factory=list, max_length=500)
    proxy_url: str = Field(default="")
    proxies: list[Annotated[str, StringConstraints(max_length=2048)]] = Field(default_factory=list, max_length=500)
    models: list[str] = Field(default_factory=lambda: ["*"])
    model_map: dict[str, str] = Field(default_factory=dict)
    request_paths: list[str] = Field(default_factory=list)
    group_slug: str = Field(default="default", max_length=48)
    allowed_groups: list[str] = Field(default_factory=list)
    weight: int = Field(default=10, ge=1, le=1000)
    priority: int = Field(default=10, ge=1, le=100)
    max_concurrency: int = Field(default=10, ge=1, le=500)
    rpm_limit: int = Field(default=120, ge=0, le=10000)
    sticky_ttl_seconds: int = Field(default=300, ge=0, le=3600)
    first_byte_timeout_sec: int = Field(default=15, ge=1, le=120)
    health_check_enabled: bool = Field(default=True)
    cost_multiplier: float = Field(default=1.0, ge=0.0, le=10.0)
    budget_limit_usd: float = Field(default=0.0, ge=0.0, le=1_000_000.0)
    daily_budget_usd: float = Field(default=0.0, ge=0.0, le=100_000.0)


class OfficialChannelPoolCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal["anthropic", "openai", "gemini"]
    keys: list[Annotated[SecretStr, Field(max_length=2048)]] = Field(min_length=1, max_length=25)
    group_slug: str = Field(min_length=2, max_length=48, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    activate: bool = Field(default=False, strict=True)
    daily_budget_usd: float = Field(default=0.0, ge=0.0, le=100_000.0)


class ChannelBulkAction(BaseModel):
    action: str = Field(pattern=r"^(enable|disable|reset_circuit|reset_daily_usage|probe|delete|delete_dead)$")
    channel_ids: list[Annotated[int, Field(gt=0, strict=True)]] = Field(default_factory=list, max_length=500)
    pool_tag: str = Field(default="", max_length=64)
    group_slug: str = Field(default="", max_length=48)


class GroupUpsert(BaseModel):
    slug: str = Field(min_length=2, max_length=48, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    name: str = Field(min_length=2, max_length=96)
    price_multiplier: float = Field(default=1.0, gt=0.0, le=20.0)
    rpm_limit: int = Field(default=600, ge=1, le=100000)
    tpm_limit: int = Field(default=1_000_000, ge=1000, le=1_000_000_000)
    max_concurrency: int = Field(default=100, ge=1, le=10000)
    fallback_group: str | None = Field(default=None, max_length=48)
    description: str = Field(default="", max_length=256)


class ModelPriceUpsert(BaseModel):
    model_pattern: str = Field(min_length=2, max_length=96)
    protocol: str = Field(default="openai", pattern=r"^(anthropic|openai|gemini)$")
    input_per_1m: float = Field(ge=0.0, le=1000.0)
    output_per_1m: float = Field(ge=0.0, le=1000.0)
    cache_write_per_1m: float = Field(ge=0.0, le=1000.0)
    cache_read_per_1m: float = Field(ge=0.0, le=1000.0)
    retail_multiplier: float = Field(default=1.0, gt=0.0, le=20.0)
    active: bool = True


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


class ExpenseCreate(BaseModel):
    expense_date: date
    amount_usd: Decimal = Field(gt=0, max_digits=14, decimal_places=6)
    category: Literal["payment_fee", "hosting", "ops", "tax", "other"]
    description: Annotated[str, StringConstraints(strip_whitespace=True, max_length=240)] = ""
    request_id: UUID

    @field_validator("expense_date", mode="before")
    @classmethod
    def validate_expense_date(cls, value: Any) -> date:
        if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
            raise ValueError("expense date must use YYYY-MM-DD")
        expense_date = date.fromisoformat(value)
        if expense_date > utcnow().date():
            raise ValueError("expense date must be on or before today (UTC)")
        return expense_date


def _ser_ch(
    ch: RelayChannel,
    *,
    wm_override: tuple[float, dict] | None = None,
    inflight_override: int | None = None,
    pool_stats_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    today_str = utcnow().strftime("%Y-%m-%d")
    wm_factor, wm_detail = wm_override if wm_override is not None else state_store.get_channel_watermark(ch.id)
    inflight = inflight_override if inflight_override is not None else ch_router.channel_inflight_count(ch.id)
    daily_used = float(ch.daily_used_usd or 0) if (ch.daily_budget_date or "") == today_str else 0.0
    try:
        base_url = _validate_channel_url(ch.base_url)
    except HTTPException:
        base_url = ""
    managed = subscription_accounts.is_subscription_auth(ch.auth_type)
    limited = managed and credentials.subscription_limit_active(ch)
    return {
        "id": ch.id,
        "name": ch.name,
        "pool_tag": ch.pool_tag or "",
        "protocol": ch.protocol,
        "auth_type": ch.auth_type,
        **({
            "pool_stats": pool_stats_override or {"active": 0, "cooldown": 0, "refreshing": 0, "banned": 0, "disabled": 0, "total": 0, "healthy_ratio": 0.0},
        } if ch.auth_type == account_pool.ACCOUNT_POOL_AUTH else {}),
        **({
            "subscription_connected": bool(ch.credentials_enc),
            "subscription_limited": limited,
            "subscription_retry_at": ch.cooldown_until.isoformat() + "Z" if limited and ch.cooldown_until else None,
        } if managed else {}),
        "base_url": base_url,
        "has_proxy": bool(ch.proxy_url_enc),
        "models": ch.models_json or ["*"],
        "model_map": ch.model_map_json or {},
        "request_paths": ch.request_paths_json,
        "group_slug": ch.group_slug or "default",
        "allowed_groups": ch.allowed_groups_json or [],
        "weight": ch.weight,
        "priority": ch.priority,
        "max_concurrency": ch.max_concurrency,
        "inflight": inflight,
        "rpm_limit": ch.rpm_limit,
        "sticky_ttl_seconds": ch.sticky_ttl_seconds,
        "first_byte_timeout_sec": ch.first_byte_timeout_sec,
        "health_check_enabled": ch.health_check_enabled,
        "cost_multiplier": float(ch.cost_multiplier),
        "budget_limit_usd": float(ch.budget_limit_usd or 0),
        "daily_budget_usd": float(ch.daily_budget_usd or 0),
        "used_budget_usd": float(ch.used_budget_usd or 0),
        "daily_used_usd": round(daily_used, 6),
        "watermark_factor": wm_factor,
        "watermark_detail": wm_detail,
        "status": ch.status,
        "consecutive_failures": ch.consecutive_failures,
        "last_checked_at": ch.last_checked_at.isoformat() + "Z" if ch.last_checked_at else None,
        "last_error": _channel_error_code(ch.last_error),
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


def _security_warnings() -> list[str]:
    warnings: list[str] = []
    if settings.secret_key in {"dev-moliply-relay-secret-change-in-production", "change-me-to-random-64-char-secret"} or len(settings.secret_key) < 24:
        warnings.append("SECRET_KEY 仍为默认或弱密钥，请在生产 .env 中替换为 ≥32 位随机高熵字符串")
    if settings.admin_password in {"admin123456", "change-me-strong-password"} or len(settings.admin_password) < 10:
        warnings.append("ADMIN_PASSWORD 仍为默认密码或少于 10 位，请立即修改强管理员密码")
    if settings.relay_internal_secret in {"dev-internal-bridge-secret", "change-me-shared-secret-with-moliply-shop"}:
        warnings.append("RELAY_INTERNAL_SECRET 仍为默认值，请替换为独立共享密钥")
    if not settings.master_aes_key.strip():
        warnings.append("MASTER_AES_KEY 未独立配置（当前由 SECRET_KEY 派生），建议配置固定 32 字节 Base64 主密钥")
    if not _socks_available():
        warnings.append("渠道使用了 socks5 出口代理，但运行环境缺少 socksio（需安装 httpx[socks]），请求会直接失败")
    return warnings


def _socks_available() -> bool:
    try:
        import socksio  # noqa: F401
    except ImportError:
        return False
    return True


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
    pending_orders = int(db.query(func.count(RelayTopupOrder.id)).filter(RelayTopupOrder.status == "PENDING").scalar() or 0)
    users_total = int(db.query(func.count(RelayUser.id)).scalar() or 0)
    return {
        "channels_total": len(channels),
        "channels_active": sum(1 for c in channels if c.status == "ACTIVE"),
        "channels_circuit_open": sum(1 for c in channels if c.status == "CIRCUIT_OPEN"),
        "channels_quota_paused": sum(1 for c in channels if c.status in {"QUOTA_EXHAUSTED", "DAILY_CAP_REACHED"}),
        "channels_subscription": sum(1 for c in channels if c.auth_type in {"oauth_token", "cce_pool", "gcp_service_account"} | set(subscription_accounts.SUBSCRIPTION_AUTH_TYPES)),
        "keys_total": int(db.query(func.count(RelayApiKey.id)).scalar() or 0),
        "keys_active": int(db.query(func.count(RelayApiKey.id)).filter(RelayApiKey.status == "ACTIVE").scalar() or 0),
        "users_total": users_total,
        "pending_orders_count": pending_orders,
        "requests_24h": int(agg[0] or 0) if agg else 0,
        "revenue_usd_24h": round(rev, 4),
        "upstream_cost_usd_24h": round(cost, 4),
        "gross_profit_usd_24h": round(rev - cost, 4),
        "avg_ttft_ms_24h": int(agg[3] or 0) if agg else 0,
        "cache_read_tokens_24h": int(agg[4] or 0) if agg else 0,
        "new_user_trial_usd": float(get_new_user_trial_usd(db)),
        "security_warnings": _security_warnings(),
    }


@admin_router.get("/analytics")
def get_operator_analytics(response: Response, days: int = Query(default=30), db: Session = Depends(get_db)) -> dict[str, Any]:
    if days not in (7, 30, 90):
        raise HTTPException(status_code=422, detail="days must be 7, 30, or 90")
    response.headers["Cache-Control"] = "private, no-store"
    return operator_analytics.summarize(db, days)


@admin_router.post("/analytics/expenses", status_code=201)
def create_operator_expense(body: ExpenseCreate, db: Session = Depends(get_db)) -> dict[str, Any]:
    values = body.model_dump(exclude={"request_id"})
    request_id = str(body.request_id)
    expense = RelayOperatingExpense(request_id=request_id, **values)
    db.add(expense)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        expense = db.query(RelayOperatingExpense).filter_by(request_id=request_id).one_or_none()
        if expense is None:
            raise
        if any(getattr(expense, key) != value for key, value in values.items()):
            raise HTTPException(status_code=409, detail="request_id already used for a different expense") from None
    return {"expense": operator_analytics.serialize_expense(expense)}


@admin_router.post("/analytics/expenses/{expense_id}/void")
def void_operator_expense(expense_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    db.execute(
        update(RelayOperatingExpense).where(
            RelayOperatingExpense.id == expense_id, RelayOperatingExpense.voided_at.is_(None),
        ).values(voided_at=utcnow())
    )
    expense = db.get(RelayOperatingExpense, expense_id)
    if expense is None:
        raise HTTPException(status_code=404, detail="expense not found")
    db.commit()
    return {"expense": operator_analytics.serialize_expense(expense)}


@admin_router.get("/diagnostics")
def system_diagnostics(db: Session = Depends(get_db)) -> dict[str, Any]:
    redis_ok = state_store._client() is not None
    epay_ok = bool(settings.epay_url.strip() and settings.epay_pid.strip() and settings.epay_key.strip())
    stripe_ok = bool(settings.stripe_secret_key.strip() and settings.stripe_webhook_secret.strip())
    usdt_ok = bool(settings.usdt_trc20_address.strip() or settings.usdt_erc20_address.strip())
    active_redeem = int(db.query(func.count(RelayRedeemCode.id)).filter(RelayRedeemCode.status == "ACTIVE").scalar() or 0)
    smtp_cfg = email_service.get_effective_smtp_config(db)
    oauth_cfg = email_service.get_effective_oauth_config(db)
    return {
        "app_env": settings.app_env,
        "public_base_url": settings.public_base_url,
        "store_url": settings.store_url,
        "database_backend": "postgresql" if settings.database_url.startswith("postgres") else "sqlite_wal",
        "redis_configured": bool(settings.redis_url.strip()),
        "redis_connected": redis_ok,
        "security_warnings": _security_warnings(),
        "new_user_trial_usd": float(get_new_user_trial_usd(db)),
        "payments": {
            "epay_wechat_alipay": epay_ok,
            "epay_public_checkout": settings.epay_checkout_enabled,
            "wise_payment_link": bool(wise_checkout_link(db)),
            "stripe_card_usd": stripe_ok,
            "usdt_wallet": usdt_ok,
            "active_redeem_codes": active_redeem,
        },
        "auth": {
            "gmail_smtp_configured": bool(smtp_cfg["configured"]),
            "email_verify_required": bool(smtp_cfg["configured"] and smtp_cfg["email_verify_required"]),
            "google_oauth": bool(oauth_cfg["google_client_id"] and oauth_cfg["google_client_secret"]),
            "github_oauth": bool(oauth_cfg["github_client_id"] and oauth_cfg["github_client_secret"]),
            "cloudflare_turnstile": bool(settings.turnstile_site_key.strip() and settings.turnstile_secret_key.strip()),
        },
        "alerts": {
            "telegram": bool(settings.alert_telegram_bot_token.strip() and settings.alert_telegram_chat_id.strip()),
            "feishu": bool(settings.alert_feishu_webhook_url.strip()),
            "wecom": bool(settings.alert_wecom_webhook_url.strip()),
            "slack": bool(settings.alert_slack_webhook_url.strip()),
            "webhook": bool(settings.alert_webhook_url.strip()),
        },
        "backup_s3": bool(settings.backup_s3_endpoint.strip() and settings.backup_s3_bucket.strip()),
    }


@admin_router.get("/auth-settings")
def get_admin_auth_settings(db: Session = Depends(get_db)) -> dict[str, Any]:
    smtp_cfg = email_service.get_effective_smtp_config(db)
    oauth_cfg = email_service.get_effective_oauth_config(db)
    base = settings.public_base_url.rstrip("/")
    return {
        "smtp": {
            "smtp_host": smtp_cfg["smtp_host"],
            "smtp_port": smtp_cfg["smtp_port"],
            "smtp_user": smtp_cfg["smtp_user"],
            "has_password": bool(smtp_cfg["smtp_password"]),
            "smtp_from_email": smtp_cfg["smtp_from_email"],
            "smtp_from_name": smtp_cfg["smtp_from_name"],
            "email_verify_required": smtp_cfg["email_verify_required"],
            "configured": smtp_cfg["configured"],
        },
        "oauth": {
            "google_client_id": oauth_cfg["google_client_id"],
            "has_google_secret": bool(oauth_cfg["google_client_secret"]),
            "github_client_id": oauth_cfg["github_client_id"],
            "has_github_secret": bool(oauth_cfg["github_client_secret"]),
            "google_callback_url": f"{base}/api/v1/auth/oauth/google/callback",
            "github_callback_url": f"{base}/api/v1/auth/oauth/github/callback",
        },
    }


@admin_router.post("/auth-settings")
def update_admin_auth_settings(payload: dict[str, Any], db: Session = Depends(get_db)) -> dict[str, Any]:
    if "smtp" in payload and isinstance(payload["smtp"], dict):
        email_service.save_smtp_config(db, payload["smtp"])
    if "oauth" in payload and isinstance(payload["oauth"], dict):
        email_service.save_oauth_config(db, payload["oauth"])
    return get_admin_auth_settings(db)


@admin_router.post("/auth-settings/test-email")
def send_admin_test_email(payload: dict[str, Any], db: Session = Depends(get_db)) -> dict[str, Any]:
    to_email = str(payload.get("to_email") or "").strip().lower()
    if not to_email or "@" not in to_email:
        raise HTTPException(status_code=400, detail="请输入接收测试验证码的邮箱地址")
    try:
        return email_service.issue_and_send_otp(db, email=to_email, purpose="test", cooldown_sec=5)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"发信失败: {exc}") from exc


@admin_router.post("/alerts/test")
def test_alert_channels() -> dict[str, Any]:
    res = send_ops_alert(
        "运维告警通道连通性测试",
        f"来自 {settings.public_base_url} 管理后台的主动测试消息，当前告警链路工作正常。",
        severity="info",
        cooldown_seconds=0,
        sync=True,
    )
    return res


@admin_router.post("/growth-settings")
def update_growth_settings(payload: dict[str, Any], db: Session = Depends(get_db)) -> dict[str, Any]:
    val = set_new_user_trial_usd(db, float(payload.get("new_user_trial_usd") or 0.0))
    return {"new_user_trial_usd": val}


@admin_router.get("/payment-settings")
def get_payment_settings(response: Response, db: Session = Depends(get_db)) -> dict[str, Any]:
    response.headers["Cache-Control"] = "private, no-store"
    return billing_routes.payment_settings_view(db)


@admin_router.post("/payment-settings/wise")
def update_wise_settings(payload: dict[str, Any], db: Session = Depends(get_db)) -> dict[str, Any]:
    saved = billing_routes.save_wise_settings(
        db, str(payload.get("link") or ""), str(payload.get("fixed_amount_usd") or ""),
    )
    return {"wise": saved, **billing_routes.payment_settings_view(db)}


@admin_router.get("/channels")
def list_channels(
    pool_tag: str = Query(default="", max_length=64),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=0, ge=0, le=500),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Paged channel list. ``page_size=0`` keeps the legacy full-table response."""
    ch_router.recover_elapsed_daily_caps(db)
    q = db.query(RelayChannel)
    if pool_tag.strip():
        q = q.filter(RelayChannel.pool_tag == pool_tag.strip().lower())
    ordered = q.order_by(RelayChannel.priority.asc(), RelayChannel.id.asc())
    if not page_size:
        rows = ordered.all()
        ids = [r.id for r in rows]
        wm_map = state_store.get_channel_watermarks_batch(ids)
        in_map = state_store.count_slots_batch([f"ch:{cid}" for cid in ids])
        pool_map = account_pool.get_all_pool_channel_stats(db) if any(r.auth_type == account_pool.ACCOUNT_POOL_AUTH for r in rows) else {}
        return {"channels": [_ser_ch(r, wm_override=wm_map.get(r.id), inflight_override=in_map.get(f"ch:{r.id}", 0), pool_stats_override=pool_map.get(r.id)) for r in rows]}
    total = ordered.count()
    rows = ordered.offset((page - 1) * page_size).limit(page_size).all()
    ids = [r.id for r in rows]
    wm_map = state_store.get_channel_watermarks_batch(ids)
    in_map = state_store.count_slots_batch([f"ch:{cid}" for cid in ids])
    pool_map = account_pool.get_all_pool_channel_stats(db) if any(r.auth_type == account_pool.ACCOUNT_POOL_AUTH for r in rows) else {}
    return {
        "channels": [_ser_ch(r, wm_override=wm_map.get(r.id), inflight_override=in_map.get(f"ch:{r.id}", 0), pool_stats_override=pool_map.get(r.id)) for r in rows],
        "page": page,
        "page_size": page_size,
        "total": total,
    }


@admin_router.post("/channels", status_code=201)
def create_channel(body: ChannelCreate, background_tasks: BackgroundTasks, db: Session = Depends(get_db)) -> dict[str, Any]:
    if db.query(RelayChannel).filter(RelayChannel.name == body.name.strip()).first():
        raise HTTPException(status_code=409, detail="渠道名称已存在")
    name = body.name.strip()
    api_key = body.api_key.strip()
    if len(name) < 2:
        raise HTTPException(status_code=422, detail="渠道名称至少需要 2 个字符")
    if body.auth_type not in {"cce_pool", "account_pool"}:
        _validate_channel_secret(body.auth_type, api_key, body.credentials)
    ch = RelayChannel(
        name=name,
        pool_tag=body.pool_tag.strip().lower(),
        protocol=body.protocol,
        auth_type=body.auth_type,
        base_url=_validate_channel_url(body.base_url),
        api_key_enc=encrypt_text(api_key),
        credentials_enc=encrypt_text(json.dumps(body.credentials)) if body.credentials else "",
        proxy_url_enc=encrypt_text(_validate_channel_url(body.proxy_url, proxy=True)),
        models_json=body.models or ["*"],
        model_map_json=body.model_map or {},
        request_paths_json=_validate_channel_paths(body.protocol, body.request_paths),
        group_slug=body.group_slug.strip().lower() or "default",
        allowed_groups_json=[g.strip().lower() for g in body.allowed_groups if g.strip()],
        weight=body.weight,
        priority=body.priority,
        max_concurrency=body.max_concurrency,
        rpm_limit=body.rpm_limit,
        sticky_ttl_seconds=body.sticky_ttl_seconds,
        first_byte_timeout_sec=body.first_byte_timeout_sec,
        health_check_enabled=body.health_check_enabled,
        cost_multiplier=Decimal(str(body.cost_multiplier)).quantize(Decimal("0.0001")),
        budget_limit_usd=Decimal(str(body.budget_limit_usd)).quantize(Decimal("0.000001")),
        daily_budget_usd=Decimal(str(body.daily_budget_usd)).quantize(Decimal("0.000001")),
        status="ACTIVE",
    )
    db.add(ch)
    _commit_channel_changes(db)
    db.refresh(ch)
    explicit_models = [str(m).strip() for m in (ch.models_json or []) if str(m).strip() and "*" not in str(m)]
    if explicit_models:
        model_discovery.sync_discovered_models_to_plaza(db, channel=ch, model_ids=explicit_models)
    if settings.app_env.strip().lower() != "test":
        background_tasks.add_task(patrol.probe_single_channel, SessionLocal, ch.id, update_status=False)
    return {"channel": _ser_ch(ch)}


@admin_router.post("/channels/batch", status_code=201)
def create_channels_batch(body: ChannelBatchCreate, background_tasks: BackgroundTasks, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Batch-import a pool of commercial API keys or cloud service accounts with round-robin proxy binding."""
    res = _create_channels_batch(body, db)
    created = res.get("channels") or []
    if created and settings.app_env.strip().lower() != "test":
        background_tasks.add_task(patrol.probe_single_channel, SessionLocal, int(created[0]["id"]), update_status=False)
    return res


def _create_channels_batch(
    body: ChannelBatchCreate, db: Session, *, activate: bool = True,
    verified_models: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    validated_paths = _validate_channel_paths(body.protocol, body.request_paths)
    prefix = body.name_prefix.strip()
    if len(prefix) < 2:
        raise HTTPException(status_code=422, detail="渠道命名前缀至少需要 2 个字符")
    eff_tag = (body.pool_tag.strip() or prefix).lower()[:64]
    base_url = _validate_channel_url(body.base_url)
    clean_proxies = [_validate_channel_url(p, proxy=True) for p in body.proxies if p.strip()]
    fallback_proxy = _validate_channel_url(body.proxy_url, proxy=True)
    if not clean_proxies and fallback_proxy:
        clean_proxies = [fallback_proxy]

    entries: list[tuple[str, str, dict[str, Any]]] = [("", "", item) for item in body.credentials_list]

    for row_number, raw_line in enumerate(body.keys, start=1):
        s = raw_line.strip()
        if not s or s.startswith("#"):
            continue
        custom_name = ""
        if "|" in s and not s.startswith("{"):
            left, s = (part.strip() for part in s.split("|", 1))
            if not left or not s:
                raise HTTPException(status_code=422, detail=f"第 {row_number} 行需要同时提供名称和凭证")
            custom_name = left[:96]

        if body.auth_type == "api_key":
            entries.append((custom_name, s, {}))
        elif s.startswith("{"):
            try:
                parsed_creds = json.loads(s)
            except ValueError:
                raise HTTPException(status_code=422, detail=f"第 {row_number} 行凭证不是有效的 JSON") from None
            if not isinstance(parsed_creds, dict):
                raise HTTPException(status_code=422, detail=f"第 {row_number} 行 JSON 凭证必须为对象")
            entries.append((custom_name, "", parsed_creds))
        elif body.auth_type == "oauth_token":
            entries.append((custom_name, "", {"access_token": s}))
        else:
            raise HTTPException(status_code=422, detail=f"第 {row_number} 行须提供 Google Cloud 服务账号 JSON 对象")

    if not 1 <= len(entries) <= 500:
        raise HTTPException(status_code=422, detail="每次请提供 1 至 500 条有效密钥或服务账号凭证")
    for _, api_secret, creds_obj in entries:
        _validate_channel_secret(body.auth_type, api_secret, creds_obj)

    # Serialize admin imports so a retry can check committed ciphertext even across workers.
    dialect = db.get_bind().dialect.name
    if dialect == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(1297042508, 1)"))
    else:
        _begin_channel_write(db)
    seen_fingerprints = _existing_channel_batch_fingerprints(
        db, pool_tag=eff_tag, protocol=body.protocol, auth_type=body.auth_type, base_url=base_url,
    )
    existing_names = {r[0] for r in db.query(RelayChannel.name).all()}
    seq = 1
    created: list[RelayChannel] = []
    skipped_duplicates = 0
    allowed_groups = [g.strip().lower() for g in body.allowed_groups if g.strip()]
    models_list = [m.strip() for m in body.models if m.strip()] or ["*"]
    group_slug = body.group_slug.strip().lower() or "default"
    cost_mult = Decimal(str(body.cost_multiplier)).quantize(Decimal("0.0001"))
    budget_lim = Decimal(str(body.budget_limit_usd)).quantize(Decimal("0.000001"))
    daily_lim = Decimal(str(body.daily_budget_usd)).quantize(Decimal("0.000001"))

    for custom_name, api_secret, creds_obj in entries:
        fp = _channel_fingerprint(body.auth_type, api_secret, creds_obj)
        if fp in seen_fingerprints:
            skipped_duplicates += 1
            continue
        seen_fingerprints.add(fp)
        ch_name = custom_name
        while not ch_name or ch_name in existing_names:
            ch_name = f"{prefix}-{seq:03d}"[:96]
            seq += 1
        existing_names.add(ch_name)
        chosen_proxy = clean_proxies[len(created) % len(clean_proxies)] if clean_proxies else ""

        ch = RelayChannel(
            name=ch_name,
            pool_tag=eff_tag,
            protocol=body.protocol,
            auth_type=body.auth_type,
            base_url=base_url,
            api_key_enc=encrypt_text(api_secret) if api_secret else "",
            credentials_enc=encrypt_text(json.dumps(creds_obj)) if creds_obj else "",
            proxy_url_enc=encrypt_text(chosen_proxy) if chosen_proxy else "",
            models_json=verified_models[api_secret] if verified_models is not None else models_list,
            model_map_json=body.model_map or {},
            request_paths_json=validated_paths,
            group_slug=group_slug,
            allowed_groups_json=allowed_groups,
            weight=body.weight,
            priority=body.priority,
            max_concurrency=body.max_concurrency,
            rpm_limit=body.rpm_limit,
            sticky_ttl_seconds=body.sticky_ttl_seconds,
            first_byte_timeout_sec=body.first_byte_timeout_sec,
            health_check_enabled=body.health_check_enabled,
            cost_multiplier=cost_mult,
            budget_limit_usd=budget_lim,
            daily_budget_usd=daily_lim,
            status="ACTIVE" if activate else "DISABLED",
        )
        db.add(ch)
        created.append(ch)

    _commit_channel_changes(db)
    return {
        "created_count": len(created),
        "skipped_duplicates": skipped_duplicates,
        "pool_tag": eff_tag,
        "channel_ids": [c.id for c in created],
        "channels": [_ser_ch(c) for c in created],
    }


def _existing_channel_batch_fingerprints(
    db: Session, *, pool_tag: str, protocol: str, auth_type: str, base_url: str,
) -> set[bytes]:
    credentials = db.query(RelayChannel.api_key_enc, RelayChannel.credentials_enc).filter_by(
        pool_tag=pool_tag, protocol=protocol, auth_type=auth_type, base_url=base_url,
    )
    seen_fingerprints: set[bytes] = set()
    for api_key_enc, credentials_enc in credentials:
        try:
            stored_key = decrypt_text(api_key_enc).strip()
            stored_creds = json.loads(decrypt_text(credentials_enc)) if credentials_enc else {}
        except (ValueError, InvalidTag):
            continue
        if isinstance(stored_creds, dict):
            seen_fingerprints.add(_channel_fingerprint(auth_type, stored_key, stored_creds))
    return seen_fingerprints


_OFFICIAL_CHANNEL_PRESETS = {
    "anthropic": ("claude", "https://api.anthropic.com", "/v1/models", {"limit": 1000}),
    "openai": ("openai", "https://api.openai.com/v1", "/models", {}),
    "gemini": ("gemini", "https://generativelanguage.googleapis.com", "/v1beta/models", {"pageSize": 1000}),
}


async def _official_channel_models(
    client: httpx.AsyncClient, provider: str, key: str,
) -> tuple[list[str], str]:
    _, base_url, catalog_path, params = _OFFICIAL_CHANNEL_PRESETS[provider]
    headers = {"Accept": "application/json"}
    if provider == "anthropic":
        headers.update({"x-api-key": key, "anthropic-version": "2023-06-01"})
    elif provider == "gemini":
        headers["x-goog-api-key"] = key
    else:
        headers["Authorization"] = f"Bearer {key}"
    try:
        response = await asyncio.wait_for(client.get(base_url + catalog_path, params=params, headers=headers), timeout=8)
    except (httpx.HTTPError, asyncio.TimeoutError):
        return [], "network_error"
    if not response.is_success:
        if response.status_code >= 500:
            return [], "upstream_unavailable"
        return [], {
            400: "invalid_key", 401: "invalid_key", 403: "permission_denied", 429: "rate_limited",
        }.get(response.status_code, "upstream_rejected")

    list_name, id_name = ("models", "name") if provider == "gemini" else ("data", "id")
    try:
        data = response.json()
    except ValueError:
        return [], "invalid_response"
    items = data.get(list_name) if isinstance(data, dict) else None
    if not isinstance(items, list):
        return [], "invalid_response"
    models = []
    for item in items[:1000]:
        name = item.get(id_name) if isinstance(item, dict) else None
        if not isinstance(name, str) or key in name:
            continue
        if provider == "gemini":
            name = name.removeprefix("models/")
            if not re.fullmatch(r"[A-Za-z0-9._-]{1,255}", name):
                continue
        elif not re.fullmatch(r"[A-Za-z0-9][-A-Za-z0-9._:/]{0,254}", name):
            continue
        models.append(name)
    return (list(dict.fromkeys(models)), "") if models else ([], "no_models")


@admin_router.post("/channels/official-pool", status_code=201)
async def create_official_channel_pool(body: OfficialChannelPoolCreate, db: Session = Depends(get_db)) -> dict[str, Any]:
    if db.get(RelayGroup, body.group_slug) is None:
        raise HTTPException(status_code=422, detail="请先创建或选择有效的客户分组")
    provider_name, base_url, _, _ = _OFFICIAL_CHANNEL_PRESETS[body.provider]
    prefix = f"official-{provider_name}"
    pool_tag = f"{prefix}-{body.group_slug}"
    fingerprints = _existing_channel_batch_fingerprints(
        db, pool_tag=pool_tag, protocol=body.provider, auth_type="api_key", base_url=base_url,
    )
    # Release the read transaction before making external requests. The insertion lock
    # checks the same fingerprints again after verification to handle concurrent imports.
    db.rollback()
    verified_models: dict[str, list[str]] = {}
    candidates: list[tuple[int, str]] = []
    failed: list[dict[str, str | int]] = []
    skipped = 0
    for line, raw_key in enumerate(body.keys, start=1):
        key = raw_key.get_secret_value().strip()
        if not key:
            continue
        if key.startswith(("#", "{")) or "|" in key or any(not "!" <= c <= "~" for c in key):
            failed.append({"line": line, "code": "invalid_key_format"})
            continue
        fingerprint = _channel_fingerprint("api_key", key, {})
        if fingerprint in fingerprints:
            skipped += 1
            continue
        fingerprints.add(fingerprint)
        candidates.append((line, key))

    if not (candidates or failed or skipped):
        raise HTTPException(status_code=422, detail="请至少输入一条 API Key")
    if candidates:
        limits = httpx.Limits(max_connections=8)
        async with httpx.AsyncClient(timeout=5, limits=limits, follow_redirects=False, trust_env=False) as client:
            results = await asyncio.gather(*(_official_channel_models(client, body.provider, key) for _, key in candidates))
        for (line, key), (models, error) in zip(candidates, results):
            if error:
                failed.append({"line": line, "code": error})
            else:
                verified_models[key] = models

    result: dict[str, Any] = {"created_count": 0, "skipped_duplicates": 0, "pool_tag": pool_tag, "channel_ids": [], "channels": []}
    if verified_models:
        body_for_insert = ChannelBatchCreate(
            name_prefix=prefix, pool_tag=pool_tag, protocol=body.provider, base_url=base_url,
            keys=list(verified_models), group_slug=body.group_slug, daily_budget_usd=body.daily_budget_usd,
        )
        result = await run_in_threadpool(
            _create_channels_batch, body_for_insert, db, activate=body.activate, verified_models=verified_models,
        )
    result["skipped_duplicates"] += skipped
    result["failed"] = sorted(failed, key=lambda item: item["line"])
    result["provider"] = body.provider
    return result


@admin_router.post("/channels/bulk-action")
async def bulk_channel_action(body: ChannelBulkAction, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Execute batch pool operations across selected IDs, pool_tag, or group_slug."""
    pool_tag = body.pool_tag.strip().lower()
    group_slug = body.group_slug.strip().lower()
    if not (body.channel_ids or pool_tag or group_slug):
        raise HTTPException(status_code=400, detail="批量操作必须指定渠道 ID、号池标签或分组")
    is_deletion = body.action in {"delete", "delete_dead"}
    if is_deletion and not (body.channel_ids or pool_tag):
        raise HTTPException(status_code=400, detail="批量删除必须指定渠道 ID 或号池标签")

    q = db.query(RelayChannel)
    if body.channel_ids:
        q = q.filter(RelayChannel.id.in_(body.channel_ids))
    if pool_tag:
        q = q.filter(RelayChannel.pool_tag == pool_tag)
    if group_slug:
        q = q.filter(RelayChannel.group_slug == group_slug)
    q = q.order_by(RelayChannel.id.asc())

    if body.action == "probe":
        ids = [channel_id for (channel_id,) in q.with_entities(RelayChannel.id)]
        db.rollback()  # Release the selection transaction before starting independent probes.
        sem = asyncio.Semaphore(10)

        async def _probe_guarded(cid: int) -> dict[str, Any]:
            async with sem:
                try:
                    return await patrol.probe_single_channel(SessionLocal, cid)
                except Exception:  # Keep other probe results and avoid returning an exception with credentials.
                    return {"channel_id": cid, "ok": False, "detail": "probe_failed"}

        results = await asyncio.gather(*(_probe_guarded(cid) for cid in ids))
        return {
            "action": "probe",
            "affected": len(results),
            "healthy": sum(1 for r in results if r.get("ok")),
            "results": list(results),
        }

    _begin_channel_write(db)
    rows = q.with_for_update().all()
    if is_deletion:
        referenced = {
            channel_id for (channel_id,) in db.query(RelayUsageLog.channel_id).filter(
                RelayUsageLog.channel_id.in_(q.with_entities(RelayChannel.id).statement)
            ).distinct()
        }
    affected = 0
    skipped_in_use = 0
    skipped_reauthorize = 0
    skipped_subscription_limit = 0
    invalidate_stickies: list[int] = []
    today_str = utcnow().strftime("%Y-%m-%d")
    for ch in rows:
        if body.action == "enable":
            if subscription_accounts.is_subscription_auth(ch.auth_type) and credentials.subscription_limit_active(ch):
                skipped_subscription_limit += 1
            elif _enable_channel(ch, today_str):
                affected += 1
            else:
                skipped_reauthorize += 1
        elif body.action == "disable":
            _pause_channel(ch)
            invalidate_stickies.append(ch.id)
            affected += 1
        elif body.action == "reset_circuit":
            if ch.status in {"ACTIVE", "CIRCUIT_OPEN"} and not (
                subscription_accounts.is_subscription_auth(ch.auth_type) and credentials.subscription_limit_active(ch)
            ):
                affected += int(_enable_channel(ch, today_str))
        elif body.action == "reset_daily_usage":
            ch.daily_used_usd = Decimal("0")
            ch.daily_budget_date = today_str
            if ch.status == "DAILY_CAP_REACHED":
                _enable_channel(ch, today_str)
            affected += 1
        elif body.action == "delete" or (body.action == "delete_dead" and ch.status in {"DISABLED_BANNED", "AUTH_EXPIRED"}):
            if ch.id in referenced or ch_router.channel_inflight_count(ch.id):
                skipped_in_use += 1
                continue
            invalidate_stickies.append(ch.id)
            db.delete(ch)
            affected += 1

    _commit_channel_changes(db)
    for channel_id in invalidate_stickies:
        state_store.invalidate_channel_stickies(channel_id)
        if is_deletion:
            adapters.evict_upstream_client(channel_id)
    result = {"action": body.action, "affected": affected}
    if is_deletion:
        result["skipped_in_use"] = skipped_in_use
    if skipped_reauthorize:
        result["skipped_reauthorize"] = skipped_reauthorize
    if skipped_subscription_limit:
        result["skipped_subscription_limit"] = skipped_subscription_limit
    return result


@admin_router.patch("/channels/{channel_id}")
def update_channel(channel_id: int, payload: dict[str, Any], db: Session = Depends(get_db)) -> dict[str, Any]:
    _begin_channel_write(db)
    ch = db.get(RelayChannel, channel_id, with_for_update=True)
    if not ch:
        raise HTTPException(status_code=404, detail="渠道不存在")
    if subscription_accounts.is_subscription_auth(ch.auth_type) and payload.keys() - {
        "weight", "priority", "max_concurrency", "rpm_limit", "sticky_ttl_seconds", "first_byte_timeout_sec",
        "budget_limit_usd", "daily_budget_usd", "cost_multiplier", "reset_used_budget", "health_check_enabled",
        "status", "proxy_url",
    }:
        raise HTTPException(status_code=409, detail="订阅渠道的账号、凭据和路由由官方授权绑定，请从订阅号池管理")
    if "name" in payload and str(payload["name"]).strip():
        new_name = str(payload["name"]).strip()[:96]
        dup = db.query(RelayChannel).filter(RelayChannel.name == new_name, RelayChannel.id != channel_id).first()
        if dup:
            raise HTTPException(status_code=409, detail="渠道名称已存在")
        ch.name = new_name
    if "protocol" in payload:
        if payload["protocol"] not in ("anthropic", "openai", "gemini"):
            raise HTTPException(status_code=422, detail="渠道协议无效")
        ch.protocol = payload["protocol"]
    if "protocol" in payload or "request_paths" in payload:
        ch.request_paths_json = _validate_channel_paths(ch.protocol, payload.get("request_paths", ch.request_paths_json))
    if "auth_type" in payload:
        if payload["auth_type"] not in ("api_key", "oauth_token", "cce_pool", "gcp_service_account", "account_pool"):
            raise HTTPException(status_code=422, detail="渠道鉴权模式无效")
        ch.auth_type = payload["auth_type"]
    if "pool_tag" in payload:
        ch.pool_tag = str(payload.get("pool_tag") or "").strip().lower()[:64]
    if "base_url" in payload:
        ch.base_url = _validate_channel_url(payload["base_url"])
    if "api_key" in payload and _secret_text(payload["api_key"]):
        secret = _secret_text(payload["api_key"])
        _validate_channel_secret("api_key", secret, {})
        ch.api_key_enc = encrypt_text(secret)
    if "credentials" in payload and isinstance(payload["credentials"], dict) and payload["credentials"]:
        if ch.auth_type in {"gcp_service_account", "oauth_token"}:
            _validate_channel_secret(ch.auth_type, "", payload["credentials"])
            ch.token_expires_at = None
        ch.credentials_enc = encrypt_text(json.dumps(payload["credentials"]))
    if "proxy_url" in payload:
        ch.proxy_url_enc = encrypt_text(_validate_channel_url(payload["proxy_url"] or "", proxy=True))
    if "models" in payload and isinstance(payload["models"], list):
        ch.models_json = [str(m).strip() for m in payload["models"] if str(m).strip()] or ["*"]
    if "model_map" in payload and isinstance(payload["model_map"], dict):
        ch.model_map_json = {str(k).strip(): str(v).strip() for k, v in payload["model_map"].items() if str(k).strip() and str(v).strip()}
    if "group_slug" in payload and str(payload["group_slug"]).strip():
        ch.group_slug = str(payload["group_slug"]).strip().lower()
    if "allowed_groups" in payload and isinstance(payload["allowed_groups"], list):
        ch.allowed_groups_json = [str(g).strip().lower() for g in payload["allowed_groups"] if str(g).strip()]
    for int_field, lo, hi in (
        ("weight", 1, 1000),
        ("priority", 1, 100),
        ("max_concurrency", 1, 500),
        ("rpm_limit", 0, 10000),
        ("sticky_ttl_seconds", 0, 3600),
        ("first_byte_timeout_sec", 1, 120),
    ):
        if int_field in payload and payload[int_field] is not None:
            try:
                number = int(payload[int_field])
            except (ValueError, TypeError, OverflowError):
                raise HTTPException(status_code=422, detail=f"{int_field} 必须为整数") from None
            setattr(ch, int_field, max(lo, min(hi, number)))
    for bool_field in ("health_check_enabled", "reset_used_budget"):
        if bool_field in payload and not isinstance(payload[bool_field], bool):
            raise HTTPException(status_code=422, detail=f"{bool_field} 必须为布尔值")
    if "health_check_enabled" in payload:
        ch.health_check_enabled = payload["health_check_enabled"]
    for decimal_field, maximum, precision in (
        ("cost_multiplier", 10, "0.0001"),
        ("budget_limit_usd", 1_000_000, "0.000001"),
        ("daily_budget_usd", 100_000, "0.000001"),
    ):
        if decimal_field not in payload or payload[decimal_field] is None:
            continue
        try:
            number = Decimal(str(payload[decimal_field]))
            if not number.is_finite() or not 0 <= number <= maximum:
                raise InvalidOperation
            setattr(ch, decimal_field, number.quantize(Decimal(precision)))
        except InvalidOperation:
            raise HTTPException(status_code=422, detail=f"{decimal_field} 必须在 0 到 {maximum} 之间") from None
    today_str = utcnow().strftime("%Y-%m-%d")
    if payload.get("reset_used_budget"):
        ch.used_budget_usd = Decimal("0")
        ch.daily_used_usd = Decimal("0")
        ch.daily_budget_date = today_str
    if ch.status in {"QUOTA_EXHAUSTED", "DAILY_CAP_REACHED"} and (
        payload.get("reset_used_budget") or "budget_limit_usd" in payload or "daily_budget_usd" in payload
    ):
        _enable_channel(ch, today_str)
    if "status" in payload:
        if payload["status"] not in ("ACTIVE", "DISABLED"):
            raise HTTPException(status_code=422, detail="渠道状态必须为 ACTIVE 或 DISABLED")
        if payload["status"] == "ACTIVE":
            if not _enable_channel(ch, today_str):
                raise HTTPException(status_code=409, detail="订阅渠道尚未就绪，请检查授权配置和上游限额")
        else:
            _pause_channel(ch)
    db.add(ch)
    _commit_channel_changes(db)
    if "proxy_url" in payload or "base_url" in payload:
        adapters.evict_upstream_client(channel_id)
    if payload.get("status") == "DISABLED":
        state_store.invalidate_channel_stickies(channel_id)
    return {"channel": _ser_ch(ch)}


def _begin_channel_write(db: Session) -> None:
    if db.get_bind().dialect.name == "sqlite":
        db.execute(text("BEGIN IMMEDIATE"))


def _commit_channel_changes(db: Session) -> None:
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="渠道名称冲突或渠道正在使用，请刷新后重试") from None


def _managed_channel_ready(ch: RelayChannel) -> bool:
    provider = subscription_accounts.provider_for_auth(ch.auth_type)
    return provider is not None and subscription_accounts.managed_channel_ready(
        ch,
        protocol=provider.protocol,
        group_slug=subscription_accounts.configured_group(provider),
        paths=tuple(ch.request_paths_json or ()),
    )


def _enable_channel(ch: RelayChannel, today_str: str) -> bool:
    if subscription_accounts.is_subscription_auth(ch.auth_type) and (
        not ch.credentials_enc or ch.status in _SUBSCRIPTION_REAUTH_STATES
        or not _managed_channel_ready(ch)
        or (ch.cooldown_until is not None and credentials.subscription_limit_active(ch))
    ):
        return False
    ch.consecutive_failures = 0
    ch.cooldown_until = None
    if ch.budget_limit_usd > 0 and ch.used_budget_usd >= ch.budget_limit_usd:
        ch.status = "QUOTA_EXHAUSTED"
        ch.last_error = "budget_limit_reached"
    elif ch.daily_budget_usd > 0 and ch.daily_budget_date == today_str and ch.daily_used_usd >= ch.daily_budget_usd:
        ch.status = "DAILY_CAP_REACHED"
        ch.last_error = f"daily_budget_reached:{today_str}"
    else:
        ch.status = "ACTIVE"
        ch.last_error = ""
    return True


def _pause_channel(ch: RelayChannel) -> None:
    if not subscription_accounts.is_subscription_auth(ch.auth_type) or ch.status not in _SUBSCRIPTION_REAUTH_STATES:
        ch.status = "DISABLED"


def _channel_error_code(value: str) -> str:
    if not value:
        return ""
    if re.fullmatch(r"budget_limit_reached|daily_budget_reached:[0-9-]{10}|(?:patrol_http|http|upstream_http|upstream_auth)_[0-9]{3}", value):
        return value
    code = value.split(":", 1)[0]
    if code in {"net", "cred", "gcp_auth_failed", "oauth_refresh_failed", "patrol_net", "credential_error", "network_error", "stream_incomplete", "stream_upstream_error"}:
        return code
    return "channel_error"


def _validate_channel_url(value: Any, *, proxy: bool = False) -> str:
    raw = value.strip() if isinstance(value, str) else None
    if proxy and raw == "":
        return ""
    schemes = {"http", "https", "socks5", "socks5h"} if proxy else {"http", "https"}
    try:
        if not raw or len(raw) > (2048 if proxy else 256) or any(c.isspace() or not c.isprintable() or c in "?#\\" for c in raw):
            raise ValueError
        parsed = urlsplit(raw)
        if parsed.scheme not in schemes or not parsed.hostname or parsed.port == 0:
            raise ValueError
        if proxy and parsed.path not in {"", "/"}:
            raise ValueError
        if not proxy and parsed.username is not None:
            raise ValueError
    except ValueError:
        label = "代理 URL" if proxy else "上游 Base URL"
        raise HTTPException(status_code=422, detail=f"{label} 格式无效") from None
    # Canonicalize scheme and host for comparisons while preserving case-sensitive path and proxy credentials.
    return raw.rstrip("/") if proxy else f"{parsed.scheme}://{parsed.netloc.lower()}{parsed.path.rstrip('/')}"


def _secret_text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _validate_channel_secret(auth_type: str, api_key: str, creds: dict[str, Any]) -> None:
    if auth_type == "api_key":
        if api_key and not api_key.startswith("{") and all("!" <= c <= "~" for c in api_key):
            return
        raise HTTPException(status_code=422, detail="请提供有效的商业 API Key")
    if auth_type == "gcp_service_account":
        email = _secret_text(creds.get("client_email"))
        key = _secret_text(creds.get("private_key")).replace("\\n", "\n")
        if "@" not in email or not key.startswith(("-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----")):
            raise HTTPException(status_code=422, detail="服务账号 JSON 必须包含有效的 client_email 和 RSA private_key")
        if creds.get("token_uri"):
            _validate_channel_url(creds["token_uri"])
        return
    access_token = _secret_text(creds.get("access_token"))
    if access_token and all("!" <= c <= "~" for c in access_token):
        return
    if _secret_text(creds.get("refresh_token")) and _secret_text(creds.get("token_url")):
        _validate_channel_url(creds["token_url"])
        return
    raise HTTPException(status_code=422, detail="OAuth2 凭证必须提供有效的 Access Token，或 Refresh Token 和签发地址")


def _channel_fingerprint(auth_type: str, api_key: str, creds: dict[str, Any]) -> bytes:
    if auth_type == "api_key":
        identity = (api_key,)
    elif auth_type == "gcp_service_account":
        pem = _secret_text(creds.get("private_key")).replace("\\n", "\n").replace("\r\n", "\n")
        identity = (_secret_text(creds.get("client_email")).lower(), pem)
    elif _secret_text(creds.get("refresh_token")):
        identity = (_secret_text(creds.get("token_url")), _secret_text(creds["refresh_token"]))
    else:
        identity = (_secret_text(creds.get("access_token")),)
    return hashlib.sha256(json.dumps(identity).encode("utf-8")).digest()


def _validate_channel_paths(protocol: str, value: Any) -> list[str]:
    supported = ch_router.CHANNEL_REQUEST_PATHS[protocol]
    if not isinstance(value, list) or any(not isinstance(path, str) or path not in supported for path in value):
        raise HTTPException(status_code=422, detail=f"请求路径必须为以下接口之一：{', '.join(supported)}")
    return list(dict.fromkeys(value))


@admin_router.get("/plaza/missing-avatars")
def admin_list_missing_avatars(db: Session = Depends(get_db)) -> dict[str, Any]:
    """List newly discovered Model Plaza providers that do not yet have a custom or built-in avatar."""
    return {"missing_avatars": model_discovery.list_missing_plaza_avatars(db)}


class AvatarUploadBody(BaseModel):
    provider_slug: str = Field(min_length=1, max_length=64)
    filename: str = Field(default="", max_length=128)
    content_type: str = Field(default="", max_length=64)
    data_base64: str = Field(min_length=4, max_length=3_000_000)


@admin_router.post("/plaza/upload-avatar")
def admin_upload_plaza_avatar(
    body: AvatarUploadBody,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Upload a persistent avatar image (`.webp/.png/.jpg/.svg`, <= 2MB) for a plaza provider."""
    import base64

    slug = model_discovery.sanitize_provider_slug(body.provider_slug)
    if not slug:
        raise HTTPException(status_code=422, detail="无效的厂商标识 (provider_slug)")
    raw_b64 = body.data_base64.strip()
    data_ct = ""
    if raw_b64.startswith("data:") and "," in raw_b64:
        header, raw_b64 = raw_b64.split(",", 1)
        data_ct = header[5:].split(";", 1)[0].strip().lower()
    orig_name = (body.filename or "").strip().lower()
    ext = ""
    for cand in (".webp", ".png", ".jpg", ".jpeg", ".svg"):
        if orig_name.endswith(cand):
            ext = cand
            break
    if not ext:
        ct = (body.content_type or data_ct or "").lower()
        ct_map = {"image/webp": ".webp", "image/png": ".png", "image/jpeg": ".jpg", "image/svg+xml": ".svg"}
        ext = ct_map.get(ct, "")
    if not ext:
        raise HTTPException(status_code=422, detail="仅支持 .webp / .png / .jpg / .svg 格式图片")
    try:
        raw = base64.b64decode(raw_b64, validate=True)
    except Exception:  # noqa: BLE001
        raise HTTPException(status_code=422, detail="无效的 Base64 图片内容") from None
    if not raw or len(raw) > 2 * 1024 * 1024:
        raise HTTPException(status_code=422, detail="图片大小须在 1B ~ 2MB 之间")

    out_dir = model_discovery.custom_avatars_dir()
    for old_ext in (".webp", ".png", ".jpg", ".jpeg", ".svg"):
        old_file = out_dir / f"{slug}{old_ext}"
        if old_file.is_file():
            old_file.unlink(missing_ok=True)
    target = out_dir / f"{slug}{ext}"
    target.write_bytes(raw)
    pricing.invalidate_price_cache()
    return {
        "ok": True,
        "provider_slug": slug,
        "avatar_url": f"/media/avatars/{target.name}",
        "missing_avatars": model_discovery.list_missing_plaza_avatars(db),
    }


@admin_router.post("/channels/{channel_id}/test")
async def test_channel(channel_id: int) -> dict[str, Any]:
    result = await patrol.probe_single_channel(SessionLocal, channel_id, update_status=False)
    if result.get("detail") == "not_found":
        raise HTTPException(status_code=404, detail="渠道不存在")
    return result


@admin_router.post("/channels/{channel_id}/reset-circuit")
def reset_circuit(channel_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    _begin_channel_write(db)
    ch = db.get(RelayChannel, channel_id, with_for_update=True)
    if not ch:
        raise HTTPException(status_code=404, detail="渠道不存在")
    if ch.status not in {"ACTIVE", "CIRCUIT_OPEN"} or (
        subscription_accounts.is_subscription_auth(ch.auth_type) and credentials.subscription_limit_active(ch)
    ):
        raise HTTPException(status_code=409, detail="此渠道当前状态不支持解除熔断")
    if not _enable_channel(ch, utcnow().strftime("%Y-%m-%d")):
        raise HTTPException(status_code=409, detail="订阅渠道尚未就绪，请检查授权配置和上游限额")
    _commit_channel_changes(db)
    return {"ok": True, "status": ch.status}


@admin_router.post("/channels/{channel_id}/disconnect-subscription")
def disconnect_subscription(channel_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    _begin_channel_write(db)
    ch = db.get(RelayChannel, channel_id, with_for_update=True)
    if not ch or not subscription_accounts.is_subscription_auth(ch.auth_type):
        raise HTTPException(status_code=404, detail="订阅渠道不存在")
    ch.credentials_enc = ""
    ch.token_expires_at = None
    ch.status = "DISABLED"
    ch.cooldown_until = None
    ch.last_error = ""
    _commit_channel_changes(db)
    state_store.invalidate_channel_stickies(channel_id)
    return {"channel": _ser_ch(ch)}


@admin_router.delete("/channels/{channel_id}")
def delete_channel(channel_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    _begin_channel_write(db)
    ch = db.get(RelayChannel, channel_id, with_for_update=True)
    if not ch:
        raise HTTPException(status_code=404, detail="渠道不存在")
    if db.query(RelayUsageLog.id).filter_by(channel_id=channel_id).first() or ch_router.channel_inflight_count(channel_id):
        raise HTTPException(status_code=409, detail="渠道有用量记录或在途请求，可暂停该渠道")
    db.delete(ch)
    _commit_channel_changes(db)
    state_store.invalidate_channel_stickies(channel_id)
    adapters.evict_upstream_client(channel_id)
    return {"deleted": channel_id}


@admin_router.get("/keys")
def list_keys(db: Session = Depends(get_db)) -> dict[str, Any]:
    return {"keys": [_ser_key(k) for k in db.query(RelayApiKey).order_by(RelayApiKey.id.desc()).limit(250).all()]}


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


@admin_router.get("/users")
def list_users(limit: int = Query(default=150, ge=1, le=500), db: Session = Depends(get_db)) -> dict[str, Any]:
    users = db.query(RelayUser).order_by(RelayUser.id.desc()).limit(limit).all()
    emails = [u.email for u in users]
    key_stats: dict[str, dict[str, Any]] = {}
    if emails:
        rows = db.query(RelayApiKey).filter(RelayApiKey.owner_email.in_(emails)).all()
        for k in rows:
            st = key_stats.setdefault(k.owner_email, {"keys": 0, "balance_usd": 0.0, "used_usd": 0.0})
            st["keys"] += 1
            st["used_usd"] += float(k.used_usd)
            if k.status in {"ACTIVE", "EXHAUSTED"}:
                st["balance_usd"] += float(max(Decimal("0"), Decimal(k.credit_limit_usd) - Decimal(k.used_usd)))
    return {
        "users": [
            {
                "id": u.id,
                "email": u.email,
                "group_slug": u.group_slug or "default",
                "rpm_limit": u.rpm_limit,
                "tpm_limit": u.tpm_limit,
                "status": u.status,
                "oauth_provider": u.oauth_provider,
                "keys_count": key_stats.get(u.email, {}).get("keys", 0),
                "balance_usd": round(key_stats.get(u.email, {}).get("balance_usd", 0.0), 4),
                "used_usd": round(key_stats.get(u.email, {}).get("used_usd", 0.0), 4),
                "last_login_at": u.last_login_at.isoformat() + "Z" if u.last_login_at else None,
                "created_at": u.created_at.isoformat() + "Z",
            }
            for u in users
        ]
    }


@admin_router.patch("/users/{user_id}")
def update_user(user_id: int, payload: dict[str, Any], db: Session = Depends(get_db)) -> dict[str, Any]:
    user = db.get(RelayUser, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="用户不存在")
    if "group_slug" in payload and str(payload["group_slug"]).strip():
        slug = str(payload["group_slug"]).strip().lower()
        if db.get(RelayGroup, slug) is None:
            raise HTTPException(status_code=404, detail=f"分组 {slug} 不存在")
        user.group_slug = slug
    if "rpm_limit" in payload and payload["rpm_limit"] is not None:
        user.rpm_limit = max(1, min(100000, int(payload["rpm_limit"])))
    if "tpm_limit" in payload and payload["tpm_limit"] is not None:
        user.tpm_limit = max(1000, min(1_000_000_000, int(payload["tpm_limit"])))
    if "status" in payload and payload["status"] in {"ACTIVE", "SUSPENDED"}:
        user.status = payload["status"]
    db.add(user)
    db.commit()
    return {"id": user.id, "email": user.email, "group_slug": user.group_slug, "status": user.status, "rpm_limit": user.rpm_limit}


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


@admin_router.get("/model-prices")
def list_model_prices(db: Session = Depends(get_db)) -> dict[str, Any]:
    builtin_map = {p.model_pattern.lower(): p for p in pricing.DEFAULT_PRICES}
    db_rows = {r.model_pattern.lower(): r for r in db.query(RelayModelPrice).all()}

    merged_keys = sorted(set(builtin_map.keys()) | set(db_rows.keys()))
    items: list[dict[str, Any]] = []
    for pat in merged_keys:
        row = db_rows.get(pat)
        spec = builtin_map.get(pat)
        if row is not None:
            proto = row.protocol
            in_1m = float(row.input_per_1m)
            out_1m = float(row.output_per_1m)
            cw_1m = float(row.cache_write_per_1m)
            cr_1m = float(row.cache_read_per_1m)
            mult = float(row.retail_multiplier)
            is_active = bool(row.active)
        else:
            assert spec is not None
            proto = spec.protocol
            in_1m = float(spec.input_per_1m)
            out_1m = float(spec.output_per_1m)
            cw_1m = float(spec.cache_write_per_1m)
            cr_1m = float(spec.cache_read_per_1m)
            mult = float(spec.retail_multiplier)
            is_active = True

        slug, prov_name, avatar_url, avatar_missing = model_discovery.resolve_model_avatar(pat, proto)
        items.append({
            "model_pattern": pat,
            "protocol": proto,
            "input_per_1m": in_1m,
            "output_per_1m": out_1m,
            "cache_write_per_1m": cw_1m,
            "cache_read_per_1m": cr_1m,
            "retail_multiplier": mult,
            "active": is_active,
            "is_builtin": pat in builtin_map,
            "is_override": row is not None,
            "provider_slug": slug,
            "provider_name": prov_name,
            "avatar_url": avatar_url,
            "avatar_missing": avatar_missing,
        })

    # Show pending (inactive) discovered models first so admins spot them immediately.
    items.sort(key=lambda x: (1 if x["active"] else 0, x["model_pattern"]))
    return {
        "models": items,
        "pending_count": sum(1 for x in items if not x["active"]),
        "missing_avatars": model_discovery.list_missing_plaza_avatars(db),
    }


class ModelPublishToggle(BaseModel):
    active: bool


@admin_router.patch("/model-prices/{model_pattern:path}/active")
def toggle_model_price_active(
    model_pattern: str, body: ModelPublishToggle, db: Session = Depends(get_db),
) -> dict[str, Any]:
    pat = model_pattern.strip().lower()
    row = db.get(RelayModelPrice, pat)
    if row is None:
        builtin = next((p for p in pricing.DEFAULT_PRICES if p.model_pattern.lower() == pat), None)
        if builtin is None:
            raise HTTPException(status_code=404, detail="未找到该模型")
        row = RelayModelPrice(
            model_pattern=pat,
            protocol=builtin.protocol,
            input_per_1m=builtin.input_per_1m,
            output_per_1m=builtin.output_per_1m,
            cache_write_per_1m=builtin.cache_write_per_1m,
            cache_read_per_1m=builtin.cache_read_per_1m,
            retail_multiplier=builtin.retail_multiplier,
            active=body.active,
        )
    else:
        row.active = body.active
    db.add(row)
    db.commit()
    pricing.invalidate_price_cache()
    return {"model_pattern": row.model_pattern, "active": row.active}


@admin_router.post("/model-prices")
def upsert_model_price(body: ModelPriceUpsert, db: Session = Depends(get_db)) -> dict[str, Any]:
    pat = body.model_pattern.strip().lower()
    row = db.get(RelayModelPrice, pat)
    if row is None:
        row = RelayModelPrice(model_pattern=pat)
    row.protocol = body.protocol
    row.input_per_1m = Decimal(str(body.input_per_1m)).quantize(Decimal("0.0001"))
    row.output_per_1m = Decimal(str(body.output_per_1m)).quantize(Decimal("0.0001"))
    row.cache_write_per_1m = Decimal(str(body.cache_write_per_1m)).quantize(Decimal("0.0001"))
    row.cache_read_per_1m = Decimal(str(body.cache_read_per_1m)).quantize(Decimal("0.0001"))
    row.retail_multiplier = Decimal(str(body.retail_multiplier)).quantize(Decimal("0.0001"))
    row.active = body.active
    db.add(row)
    db.commit()
    pricing.invalidate_price_cache()
    return {"model_pattern": row.model_pattern, "active": row.active}


@admin_router.delete("/model-prices/{model_pattern:path}")
def delete_model_price(model_pattern: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.get(RelayModelPrice, model_pattern.strip().lower())
    if row is None:
        raise HTTPException(status_code=404, detail="未找到自定义价格覆盖项")
    db.delete(row)
    db.commit()
    pricing.invalidate_price_cache()
    return {"deleted": model_pattern}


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
                "channel_breakdown": r.channel_breakdown_json or [],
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
def list_recent_logs(limit: int = Query(default=60, ge=1, le=300), db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.query(RelayUsageLog).order_by(RelayUsageLog.id.desc()).limit(limit).all()
    return {
        "logs": [
            {
                "id": r.id,
                "request_id": r.request_id,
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


class CceSubscriptionSyncBody(BaseModel):
    provider: str = Field(min_length=2, max_length=32)
    profile_id: str = Field(min_length=2, max_length=64)
    email: str = Field(default="", max_length=160)
    access_token: str = Field(default="", max_length=16384)
    refresh_token: str = Field(default="", max_length=16384)
    expires_in: int = Field(default=3600, ge=60, le=2592000)
    scope: str = Field(default="", max_length=512)
    project: str = Field(default="", max_length=128)
    proxy_url: str = Field(default="", max_length=512)
    group_slug: str = Field(default="", max_length=48)
    activate: bool = Field(default=True)
    max_concurrency: int = Field(default=1, ge=1, le=10)
    sticky_ttl_seconds: int = Field(default=1800, ge=60, le=86400)


@bridge_router.post("/cce/sync-subscription", dependencies=[Depends(_require_internal_secret)])
def bridge_sync_cce_subscription(body: CceSubscriptionSyncBody, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Accept a CCE-managed Claude/OpenAI/Gemini subscription account + its sticky residential proxy."""
    from app import subscription_routes

    return subscription_routes.upsert_cce_subscription_channel(
        db,
        provider_key=body.provider,
        profile_id=body.profile_id,
        email=body.email,
        access_token=body.access_token,
        refresh_token=body.refresh_token,
        expires_in=body.expires_in,
        scope=body.scope,
        project=body.project,
        proxy_url=body.proxy_url,
        group_slug=body.group_slug,
        activate=body.activate,
        max_concurrency=body.max_concurrency,
        sticky_ttl_seconds=body.sticky_ttl_seconds,
    )


# ---------------------------------------------------------------------------
# Account Pool Channel (`auth_type == 'account_pool'`) & Proxy Pool Admin APIs
# ---------------------------------------------------------------------------

class PoolProxyCreate(BaseModel):
    name: str = Field(min_length=2, max_length=96)
    region: str = Field(default="", max_length=32)
    proxy_url: str = Field(min_length=8, max_length=512)
    max_accounts: int = Field(default=5, ge=1, le=500)


class PoolAccountBatchAdd(BaseModel):
    label: str = Field(default="", max_length=120)
    access_token: str = Field(default="")
    refresh_token: str = Field(default="")
    token_url: str = Field(default="", max_length=256)
    auth_scheme: str = Field(default="", max_length=24)
    proxy_id: int | None = None
    proxy_url: str = Field(default="", max_length=512)
    weight: int = Field(default=10, ge=1, le=1000)
    remaining_quota: int = Field(default=100, ge=1, le=100000)
    max_concurrency: int = Field(default=4, ge=1, le=100)
    lines: list[str] = Field(default_factory=list, max_length=500)
    auto_assign_proxy: bool = Field(default=True)


class PoolAccountUpdate(BaseModel):
    label: str | None = Field(default=None, max_length=120)
    status: str | None = Field(default=None, pattern=r"^(ACTIVE|COOLDOWN|REFRESHING|BANNED|DISABLED)$")
    access_token: str | None = None
    refresh_token: str | None = None
    token_url: str | None = Field(default=None, max_length=256)
    proxy_id: int | None = None
    proxy_url: str | None = Field(default=None, max_length=512)
    weight: int | None = Field(default=None, ge=1, le=1000)
    remaining_quota: int | None = Field(default=None, ge=1, le=100000)
    max_concurrency: int | None = Field(default=None, ge=1, le=100)


def _ser_pool_acct(a: RelayPoolAccount, proxy_names: dict[int, str] | None = None) -> dict[str, Any]:
    inflight = state_store.count_slots(f"pool_acct:{a.id}")
    return {
        "id": a.id,
        "channel_id": a.channel_id,
        "label": a.label or f"#{a.id}",
        "auth_scheme": a.auth_scheme,
        "has_refresh_token": bool(a.refresh_token_enc),
        "token_url": a.token_url,
        "token_expires_at": a.token_expires_at.isoformat() + "Z" if a.token_expires_at else None,
        "proxy_id": a.proxy_id,
        "proxy_name": (proxy_names or {}).get(a.proxy_id, "") if a.proxy_id else ("独立代理" if a.proxy_url_enc else "直连"),
        "status": a.status,
        "weight": a.weight,
        "remaining_quota": a.remaining_quota,
        "max_concurrency": a.max_concurrency,
        "inflight": inflight,
        "consecutive_failures": a.consecutive_failures,
        "cooldown_until": a.cooldown_until.isoformat() + "Z" if a.cooldown_until else None,
        "ban_reason": a.ban_reason,
        "last_used_at": a.last_used_at.isoformat() + "Z" if a.last_used_at else None,
        "last_checked_at": a.last_checked_at.isoformat() + "Z" if a.last_checked_at else None,
    }


@admin_router.get("/pool/proxies")
def list_pool_proxies(db: Session = Depends(get_db)) -> dict[str, Any]:
    proxies = db.query(RelayPoolProxy).order_by(RelayPoolProxy.id.asc()).all()
    counts = dict(
        db.query(RelayPoolAccount.proxy_id, func.count(RelayPoolAccount.id))
        .filter(RelayPoolAccount.proxy_id.isnot(None))
        .group_by(RelayPoolAccount.proxy_id)
        .all()
    )
    return {
        "proxies": [
            {
                "id": p.id,
                "name": p.name,
                "region": p.region or "默认",
                "max_accounts": p.max_accounts,
                "bound_accounts": int(counts.get(p.id, 0)),
                "status": p.status,
                "last_error": p.last_error,
            }
            for p in proxies
        ]
    }


@admin_router.post("/pool/proxies")
def create_pool_proxy(body: PoolProxyCreate, db: Session = Depends(get_db)) -> dict[str, Any]:
    name = body.name.strip()
    if db.query(RelayPoolProxy).filter(RelayPoolProxy.name == name).first():
        raise HTTPException(status_code=409, detail="代理名称已存在")
    clean_url = _validate_channel_url(body.proxy_url, proxy=True)
    p = RelayPoolProxy(name=name, region=body.region.strip()[:32], proxy_url_enc=encrypt_text(clean_url), max_accounts=body.max_accounts)
    db.add(p)
    db.commit()
    db.refresh(p)
    return {"id": p.id, "name": p.name, "region": p.region, "max_accounts": p.max_accounts, "status": p.status}


@admin_router.delete("/pool/proxies/{proxy_id}")
def delete_pool_proxy(proxy_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    p = db.get(RelayPoolProxy, proxy_id)
    if p is None:
        raise HTTPException(status_code=404, detail="代理节点不存在")
    db.delete(p)
    db.commit()
    adapters.evict_upstream_client(f"pool-proxy:{proxy_id}")
    return {"deleted": True, "id": proxy_id}


@admin_router.get("/channels/{channel_id}/pool/accounts")
def list_channel_pool_accounts(channel_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    ch = db.get(RelayChannel, channel_id)
    if ch is None:
        raise HTTPException(status_code=404, detail="渠道不存在")
    accts = db.query(RelayPoolAccount).filter(RelayPoolAccount.channel_id == channel_id).order_by(RelayPoolAccount.id.asc()).all()
    p_names = {p.id: p.name for p in db.query(RelayPoolProxy).all()}
    return {
        "channel_id": channel_id,
        "channel_name": ch.name,
        "protocol": ch.protocol,
        "stats": account_pool.get_channel_pool_stats(db, channel_id),
        "accounts": [_ser_pool_acct(a, p_names) for a in accts],
    }


def _pick_auto_proxy_id(db: Session) -> int | None:
    proxies = db.query(RelayPoolProxy).filter(RelayPoolProxy.status == "ACTIVE").order_by(RelayPoolProxy.id.asc()).all()
    if not proxies:
        return None
    counts = dict(
        db.query(RelayPoolAccount.proxy_id, func.count(RelayPoolAccount.id))
        .filter(RelayPoolAccount.proxy_id.isnot(None))
        .group_by(RelayPoolAccount.proxy_id)
        .all()
    )
    candidates = [(int(counts.get(p.id, 0)), p.id) for p in proxies if int(counts.get(p.id, 0)) < int(p.max_accounts or 5)]
    if not candidates:
        return None
    candidates.sort()
    return candidates[0][1]


@admin_router.post("/channels/{channel_id}/pool/accounts")
def add_channel_pool_accounts(channel_id: int, body: PoolAccountBatchAdd, db: Session = Depends(get_db)) -> dict[str, Any]:
    ch = db.get(RelayChannel, channel_id)
    if ch is None:
        raise HTTPException(status_code=404, detail="渠道不存在")
    if ch.auth_type != account_pool.ACCOUNT_POOL_AUTH:
        raise HTTPException(status_code=400, detail="仅号池模式 (account_pool) 渠道支持挂载号池账号")

    default_scheme = body.auth_scheme.strip().lower() or account_pool._default_auth_scheme(ch.protocol)
    created: list[RelayPoolAccount] = []

    raw_items: list[tuple[str, str, str]] = []
    if body.lines:
        for idx, raw in enumerate(body.lines, start=1):
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            parts = [p.strip() for p in s.split("|")]
            if len(parts) == 1:
                raw_items.append((f"{ch.name}-#{idx}", parts[0], ""))
            elif len(parts) == 2:
                raw_items.append((parts[0] or f"{ch.name}-#{idx}", parts[1], ""))
            else:
                raw_items.append((parts[0] or f"{ch.name}-#{idx}", parts[1], parts[2]))
    elif body.access_token.strip():
        raw_items.append((body.label.strip() or f"{ch.name}-acct", body.access_token.strip(), body.proxy_url.strip()))
    else:
        raise HTTPException(status_code=422, detail="请提供至少一条 Token 或账号")

    for label, tok, row_proxy in raw_items:
        pid = body.proxy_id
        p_url_enc = ""
        if row_proxy:
            p_url_enc = encrypt_text(_validate_channel_url(row_proxy, proxy=True))
            pid = None
        elif pid is None and body.auto_assign_proxy:
            pid = _pick_auto_proxy_id(db)
        acct = RelayPoolAccount(
            channel_id=channel_id,
            label=label[:120],
            auth_scheme=default_scheme,
            access_token_enc=encrypt_text(tok),
            refresh_token_enc=encrypt_text(body.refresh_token.strip()) if body.refresh_token.strip() else "",
            token_url=body.token_url.strip()[:256],
            proxy_id=pid,
            proxy_url_enc=p_url_enc,
            weight=body.weight,
            remaining_quota=body.remaining_quota,
            max_concurrency=body.max_concurrency,
            status="ACTIVE",
        )
        db.add(acct)
        db.flush()
        created.append(acct)

    db.commit()
    p_names = {p.id: p.name for p in db.query(RelayPoolProxy).all()}
    return {
        "added": len(created),
        "stats": account_pool.get_channel_pool_stats(db, channel_id),
        "accounts": [_ser_pool_acct(a, p_names) for a in created],
    }


@admin_router.patch("/channels/{channel_id}/pool/accounts/{account_id}")
def update_channel_pool_account(
    channel_id: int, account_id: int, body: PoolAccountUpdate, db: Session = Depends(get_db),
) -> dict[str, Any]:
    acct = db.query(RelayPoolAccount).filter(RelayPoolAccount.id == account_id, RelayPoolAccount.channel_id == channel_id).first()
    if acct is None:
        raise HTTPException(status_code=404, detail="号池账号不存在")
    if body.label is not None:
        acct.label = body.label.strip()[:120]
    if body.status is not None:
        acct.status = body.status
        if body.status == "ACTIVE":
            acct.cooldown_until = None
            acct.consecutive_failures = 0
            acct.ban_reason = ""
    if body.access_token is not None and body.access_token.strip():
        acct.access_token_enc = encrypt_text(body.access_token.strip())
    if body.refresh_token is not None:
        acct.refresh_token_enc = encrypt_text(body.refresh_token.strip()) if body.refresh_token.strip() else ""
    if body.token_url is not None:
        acct.token_url = body.token_url.strip()[:256]
    if body.proxy_id is not None:
        acct.proxy_id = body.proxy_id if body.proxy_id > 0 else None
    if body.proxy_url is not None:
        clean_p = _validate_channel_url(body.proxy_url, proxy=True) if body.proxy_url.strip() else ""
        acct.proxy_url_enc = encrypt_text(clean_p) if clean_p else ""
    if body.weight is not None:
        acct.weight = body.weight
    if body.remaining_quota is not None:
        acct.remaining_quota = body.remaining_quota
    if body.max_concurrency is not None:
        acct.max_concurrency = body.max_concurrency
    db.commit()
    p_names = {p.id: p.name for p in db.query(RelayPoolProxy).all()}
    return _ser_pool_acct(acct, p_names)


@admin_router.delete("/channels/{channel_id}/pool/accounts/{account_id}")
def delete_channel_pool_account(channel_id: int, account_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    acct = db.query(RelayPoolAccount).filter(RelayPoolAccount.id == account_id, RelayPoolAccount.channel_id == channel_id).first()
    if acct is None:
        raise HTTPException(status_code=404, detail="号池账号不存在")
    db.delete(acct)
    db.commit()
    return {"deleted": True, "id": account_id}


@admin_router.post("/channels/{channel_id}/pool/accounts/{account_id}/probe")
async def probe_channel_pool_account_route(channel_id: int, account_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    ch = db.get(RelayChannel, channel_id)
    acct = db.query(RelayPoolAccount).filter(RelayPoolAccount.id == account_id, RelayPoolAccount.channel_id == channel_id).first()
    if ch is None or acct is None:
        raise HTTPException(status_code=404, detail="渠道或号池账号不存在")
    return await account_pool.probe_pool_account(db, ch, acct)


@admin_router.post("/channels/{channel_id}/pool/probe-all")
async def probe_channel_pool_all_route(channel_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    from app.database import SessionLocal

    ch = db.get(RelayChannel, channel_id)
    if ch is None:
        raise HTTPException(status_code=404, detail="渠道不存在")
    results = await account_pool.probe_channel_pool_concurrent(channel_id, SessionLocal)
    ok_cnt = sum(1 for r in results if r.get("ok"))
    return {"channel_id": channel_id, "total": len(results), "ok_count": ok_cnt, "results": results}


# ---------------------------------------------------------------------------
# Subscription plan-usage pool (`auth_type == 'subscription_pool'`)
# ---------------------------------------------------------------------------

class SubPoolAccountUpdate(BaseModel):
    label: str | None = Field(default=None, max_length=120)
    status: str | None = Field(default=None, pattern=r"^(ACTIVE|COOLDOWN|REAUTH|BANNED|DISABLED)$")
    weight: int | None = Field(default=None, ge=1, le=1000)
    max_concurrency: int | None = Field(default=None, ge=1, le=100)
    window_limit: int | None = Field(default=None, ge=0, le=1_000_000)
    plan_tier: str | None = Field(default=None, max_length=32)


class ProxyPoolBulk(BaseModel):
    provider: str = Field(default="", max_length=24)
    mode: str = Field(default="rotating_gateway", pattern=r"^(static_sticky|rotating_gateway|self_hosted)$")
    region: str = Field(default="", max_length=32)
    max_accounts: int = Field(default=1, ge=1, le=500)
    session_ttl_seconds: int = Field(default=0, ge=0, le=604_800)
    lines: list[str] = Field(default_factory=list, max_length=500)


def _ser_sub_account(a: RelaySubscriptionAccount) -> dict[str, Any]:
    remaining = max(0, int(a.window_limit or 0) - int(a.window_used or 0)) if a.window_limit else None
    return {
        "id": a.id,
        "channel_id": a.channel_id,
        "provider": a.provider,
        "variant": a.variant,
        "label": a.label or f"#{a.id}",
        "plan_tier": a.plan_tier,
        "status": a.status,
        "weight": a.weight,
        "max_concurrency": a.max_concurrency,
        "inflight": state_store.count_slots(f"sub_acct:{a.id}"),
        "egress_ip": a.egress_ip,
        "has_egress": a.proxy_id is not None,
        "window_kind": a.window_kind,
        "window_used": a.window_used,
        "window_limit": a.window_limit,
        "window_remaining": remaining,
        "window_reset_at": a.window_reset_at.isoformat() + "Z" if a.window_reset_at else None,
        "week_used": a.week_used,
        "token_expires_at": a.token_expires_at.isoformat() + "Z" if a.token_expires_at else None,
        "consecutive_failures": a.consecutive_failures,
        "reauth_failures": a.reauth_failures,
        "cooldown_until": a.cooldown_until.isoformat() + "Z" if a.cooldown_until else None,
        "ban_reason": a.ban_reason,
        "last_used_at": a.last_used_at.isoformat() + "Z" if a.last_used_at else None,
        "last_warm_at": a.last_warm_at.isoformat() + "Z" if a.last_warm_at else None,
        "warm_failures": a.warm_failures,
    }


@admin_router.get("/subscription-pool/{channel_id}/accounts")
def list_sub_pool_accounts(
    channel_id: int, page: int = Query(default=1, ge=1), page_size: int = Query(default=50, ge=0, le=500),
    status: str = Query(default=""), db: Session = Depends(get_db),
) -> dict[str, Any]:
    ch = db.get(RelayChannel, channel_id)
    if ch is None:
        raise HTTPException(status_code=404, detail="渠道不存在")
    q = db.query(RelaySubscriptionAccount).filter_by(channel_id=channel_id)
    if status.strip():
        q = q.filter(RelaySubscriptionAccount.status == status.strip().upper())
    total = q.count()
    rows = q.order_by(RelaySubscriptionAccount.id.asc())
    if page_size:
        rows = rows.offset((page - 1) * page_size).limit(page_size)
    tier = subscription_pool.egress_tier(ch.protocol)
    return {
        "channel_id": channel_id,
        "channel_name": ch.name,
        "provider": ch.protocol,
        "egress_tier": tier,
        "stats": subscription_pool.channel_stats(db, channel_id),
        "total": total,
        "accounts": [_ser_sub_account(a) for a in rows.all()],
    }


@admin_router.patch("/subscription-pool/accounts/{account_id}")
def update_sub_pool_account(account_id: int, body: SubPoolAccountUpdate, db: Session = Depends(get_db)) -> dict[str, Any]:
    acct = db.get(RelaySubscriptionAccount, account_id)
    if acct is None:
        raise HTTPException(status_code=404, detail="订阅号池账号不存在")
    if body.label is not None:
        acct.label = body.label.strip()[:120]
    if body.weight is not None:
        acct.weight = body.weight
    if body.max_concurrency is not None:
        acct.max_concurrency = body.max_concurrency
    if body.window_limit is not None:
        acct.window_limit = body.window_limit
    if body.plan_tier is not None:
        acct.plan_tier = body.plan_tier.strip()[:32]
    if body.status is not None:
        acct.status = body.status
        if body.status == "ACTIVE":
            acct.cooldown_until = None
            acct.consecutive_failures = 0
            acct.reauth_failures = 0
            acct.ban_reason = ""
    db.commit()
    return _ser_sub_account(acct)


@admin_router.delete("/subscription-pool/accounts/{account_id}")
def delete_sub_pool_account(account_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    acct = db.get(RelaySubscriptionAccount, account_id)
    if acct is None:
        raise HTTPException(status_code=404, detail="订阅号池账号不存在")
    subscription_pool.release_proxy(db, acct)
    db.delete(acct)
    db.commit()
    return {"deleted": True, "id": account_id}


@admin_router.post("/subscription-pool/accounts/{account_id}/probe")
async def probe_sub_pool_account(account_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    acct = db.get(RelaySubscriptionAccount, account_id)
    if acct is None:
        raise HTTPException(status_code=404, detail="订阅号池账号不存在")
    ch = db.get(RelayChannel, acct.channel_id)
    return await subscription_pool.probe(db, acct, channel_name=ch.name if ch else "")


@admin_router.post("/subscription-pool/accounts/{account_id}/verify-egress")
async def verify_sub_pool_egress(account_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    acct = db.get(RelaySubscriptionAccount, account_id)
    if acct is None:
        raise HTTPException(status_code=404, detail="订阅号池账号不存在")
    proxy = db.get(RelayPoolProxy, acct.proxy_id) if acct.proxy_id else None
    try:
        ip = await subscription_pool.verify_egress(db, acct, proxy)
    except subscription_pool.PoolUnavailable as exc:
        subscription_pool.mark_egress_failed(db, account_id, reason=str(exc))
        raise HTTPException(status_code=502, detail=str(exc)) from None
    acct.egress_ip = ip
    acct.last_checked_at = utcnow()
    db.commit()
    return {"account_id": account_id, "egress_ip": ip}


@admin_router.get("/proxy-pool")
def list_proxy_pool(provider: str = Query(default=""), db: Session = Depends(get_db)) -> dict[str, Any]:
    q = db.query(RelayPoolProxy)
    if provider.strip():
        q = q.filter(RelayPoolProxy.provider == provider.strip().lower())
    rows = q.order_by(RelayPoolProxy.id.asc()).all()
    idle_reclaimed = 0
    return {
        "proxies": [
            {
                "id": p.id, "name": p.name, "provider": p.provider, "mode": p.mode,
                "region": p.region, "used": p.used, "max_accounts": p.max_accounts,
                "session_ttl_seconds": p.session_ttl_seconds, "status": p.status,
                "last_egress_ip": p.last_egress_ip, "last_error": p.last_error,
                "cost_usd_month": float(p.cost_usd_month or 0),
            }
            for p in rows
        ],
        "capacity": {
            "total_slots": sum(int(p.max_accounts or 1) for p in rows),
            "used_slots": sum(int(p.used or 0) for p in rows),
        },
        "idle_reclaimed": idle_reclaimed,
    }


@admin_router.post("/proxy-pool/bulk", status_code=201)
def bulk_add_proxy_pool(body: ProxyPoolBulk, db: Session = Depends(get_db)) -> dict[str, Any]:
    provider = body.provider.strip().lower()
    created: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    for index, raw in enumerate(body.lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        try:
            url = _validate_channel_url(parts[0], proxy=True)
        except HTTPException:
            failed.append({"line": index, "code": "invalid_url"})
            continue
        name = (parts[1] if len(parts) > 1 and parts[1] else f"{provider or 'px'}-{uuid.uuid4().hex[:8]}")[:96]
        if db.query(RelayPoolProxy).filter_by(name=name).first():
            failed.append({"line": index, "code": "duplicate_name"})
            continue
        node = RelayPoolProxy(
            name=name, proxy_url_enc=encrypt_text(url), provider=provider, mode=body.mode,
            region=(parts[2] if len(parts) > 2 else body.region)[:32],
            max_accounts=body.max_accounts, session_ttl_seconds=body.session_ttl_seconds,
        )
        db.add(node)
        created.append(node)
    db.commit()
    return {"created": len(created), "failed": failed, "ids": [n.id for n in created]}


@admin_router.post("/proxy-pool/{proxy_id}/verify")
async def verify_proxy_pool(proxy_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    node = db.get(RelayPoolProxy, proxy_id)
    if node is None:
        raise HTTPException(status_code=404, detail="代理节点不存在")
    stub = RelaySubscriptionAccount(provider=node.provider, egress_session=uuid.uuid4().hex[:12])
    try:
        ip = await subscription_pool.verify_egress(db, stub, node)
    except subscription_pool.PoolUnavailable as exc:
        node.last_error = str(exc)[:240]
        node.status = "COOLDOWN"
        db.commit()
        raise HTTPException(status_code=502, detail=str(exc)) from None
    db.execute(
        update(RelayPoolProxy).where(RelayPoolProxy.id == proxy_id)
        .values(last_egress_ip=ip, last_checked_at=utcnow(), last_error="", status="ACTIVE")
    )
    db.commit()
    return {"id": proxy_id, "egress_ip": ip}


@admin_router.post("/subscription-pool/reclaim-idle")
def reclaim_idle_egress(db: Session = Depends(get_db)) -> dict[str, Any]:
    return {"released": subscription_pool.reclaim_idle_proxies(db)}
