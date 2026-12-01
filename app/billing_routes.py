"""In-site multi-rail billing & top-up checkout for moliply.com.

Supports:
- WeChat Pay (CNY via Epay / native QR)
- Alipay (CNY via Epay / face-to-face QR)
- International Bank Card / Apple Pay (USD via Stripe Checkout)
- USDT TRC20 / ERC20 (USD stablecoin)
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from decimal import Decimal, ROUND_HALF_UP
from typing import Any
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth_routes import require_admin, require_user
from app.config import settings
from app.database import get_db
from app.engine import accounting
from app.models import RelayApiKey, RelayTopupOrder, RelayUser, utcnow

billing_router = APIRouter(prefix="/api/v1", tags=["billing"])

_SUPPORTED_METHODS = {"wechat", "alipay", "stripe_card", "usdt"}


class CreateTopupBody(BaseModel):
    amount_usd: float = Field(ge=1.0, le=5000.0)
    payment_method: str = Field(min_length=2, max_length=32)
    target_key_id: int | None = None


def _epay_sign(params: dict[str, str], secret: str) -> str:
    items = sorted((k, v) for k, v in params.items() if k not in {"sign", "sign_type"} and v != "")
    raw = "&".join(f"{k}={v}" for k, v in items) + secret
    return hashlib.md5(raw.encode("utf-8")).hexdigest()


def _fulfill_order_idempotent(db: Session, order: RelayTopupOrder, *, provider_ref: str = "") -> RelayTopupOrder:
    if order.status == "PAID":
        return order

    credit = Decimal(order.amount_usd).quantize(Decimal("0.000001"))
    target_key: RelayApiKey | None = None
    if order.target_key_id:
        target_key = (
            db.query(RelayApiKey)
            .filter(
                RelayApiKey.id == order.target_key_id,
                RelayApiKey.owner_email == order.user_email,
                RelayApiKey.status == "ACTIVE",
            )
            .first()
        )

    if target_key is not None:
        target_key.credit_limit_usd = Decimal(target_key.credit_limit_usd) + credit
        db.add(target_key)
        order.issued_key_prefix = target_key.key_prefix
    else:
        # Credit existing primary active key if none specified, or mint a new key
        existing = (
            db.query(RelayApiKey)
            .filter(RelayApiKey.owner_email == order.user_email, RelayApiKey.status == "ACTIVE")
            .order_by(RelayApiKey.id.asc())
            .first()
        )
        if existing is not None:
            existing.credit_limit_usd = Decimal(existing.credit_limit_usd) + credit
            db.add(existing)
            order.target_key_id = existing.id
            order.issued_key_prefix = existing.key_prefix
        else:
            row, plaintext = accounting.issue_relay_key(
                db,
                credit_limit_usd=credit,
                label=f"Top-Up {order.order_no}",
                owner_email=order.user_email,
                order_no=order.order_no,
                rpm_limit=120 if credit >= Decimal("20") else 60,
            )
            order.target_key_id = row.id
            order.issued_key_prefix = row.key_prefix
            order.issued_key_plaintext_once = plaintext

    order.status = "PAID"
    if provider_ref:
        order.provider_ref = provider_ref[:128]
    order.paid_at = utcnow()
    db.add(order)
    db.commit()
    db.refresh(order)
    return order


def _serialize_order(o: RelayTopupOrder, *, include_plaintext: bool = False) -> dict[str, Any]:
    return {
        "order_no": o.order_no,
        "status": o.status,
        "payment_method": o.payment_method,
        "gateway_mode": o.gateway_mode,
        "amount_usd": float(o.amount_usd),
        "amount_cny": float(o.amount_cny),
        "currency": o.currency,
        "target_key_id": o.target_key_id,
        "checkout_url": o.checkout_url,
        "qr_data": o.qr_data,
        "wallet_address": settings.usdt_trc20_address if o.payment_method == "usdt" else "",
        "issued_key_prefix": o.issued_key_prefix,
        "plaintext_key": o.issued_key_plaintext_once if (include_plaintext and o.status == "PAID") else "",
        "paid_at": (o.paid_at.isoformat() + "Z") if o.paid_at else None,
        "created_at": o.created_at.isoformat() + "Z",
    }


@billing_router.get("/billing/methods")
def list_billing_methods() -> dict[str, Any]:
    epay_ready = bool(settings.epay_url and settings.epay_pid and settings.epay_key)
    stripe_ready = bool(settings.stripe_secret_key)
    usdt_ready = bool(settings.usdt_trc20_address)
    return {
        "usd_to_cny_rate": float(settings.usd_to_cny_rate),
        "presets_usd": [5, 20, 50, 100],
        "methods": [
            {
                "id": "wechat",
                "name_zh": "微信支付",
                "name_en": "WeChat Pay",
                "currency": "CNY",
                "badge_zh": "实时汇率 · 扫码秒到",
                "badge_en": "Instant CNY QR",
                "live": epay_ready,
            },
            {
                "id": "alipay",
                "name_zh": "支付宝",
                "name_en": "Alipay",
                "currency": "CNY",
                "badge_zh": "实时汇率 · 扫码/跳转",
                "badge_en": "Instant CNY Checkout",
                "live": epay_ready,
            },
            {
                "id": "stripe_card",
                "name_zh": "国际银行卡 / Apple Pay",
                "name_en": "Bank Card / Apple Pay",
                "currency": "USD",
                "badge_zh": "Visa · Mastercard · USD 美元",
                "badge_en": "Visa · Mastercard · USD",
                "live": stripe_ready,
            },
            {
                "id": "usdt",
                "name_zh": "USDT (TRC20)",
                "name_en": "USDT (TRC20)",
                "currency": "USD",
                "badge_zh": "美元稳定币 · 0 汇损",
                "badge_en": "USD Stablecoin · Zero FX",
                "live": usdt_ready,
            },
        ],
    }


@billing_router.post("/billing/orders", status_code=201)
async def create_topup_order(
    body: CreateTopupBody,
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    method = body.payment_method.strip().lower()
    if method not in _SUPPORTED_METHODS:
        raise HTTPException(status_code=400, detail="不支持的支付方式 / Unsupported payment method")

    amt_usd = Decimal(str(body.amount_usd)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    amt_cny = (amt_usd * Decimal(str(settings.usd_to_cny_rate))).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    currency = "CNY" if method in {"wechat", "alipay"} else "USD"
    order_no = f"TOP-{time.strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(3).upper()}"

    if body.target_key_id is not None:
        owned = (
            db.query(RelayApiKey)
            .filter(RelayApiKey.id == body.target_key_id, RelayApiKey.owner_email == user.email, RelayApiKey.status == "ACTIVE")
            .first()
        )
        if owned is None:
            raise HTTPException(status_code=404, detail="目标 API Key 不存在或已失效")

    checkout_url = ""
    qr_data = ""
    gateway_mode = "pending_config"
    provider_ref = ""
    base = settings.public_base_url.rstrip("/")

    if method == "stripe_card" and settings.stripe_secret_key:
        cents = int((amt_usd * 100).to_integral_value())
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                "https://api.stripe.com/v1/checkout/sessions",
                auth=(settings.stripe_secret_key, ""),
                data={
                    "mode": "payment",
                    "success_url": f"{base}/workspace?topup=success&order={order_no}",
                    "cancel_url": f"{base}/workspace?topup=cancel&order={order_no}",
                    "customer_email": user.email,
                    "client_reference_id": order_no,
                    "metadata[order_no]": order_no,
                    "line_items[0][quantity]": "1",
                    "line_items[0][price_data][currency]": "usd",
                    "line_items[0][price_data][unit_amount]": str(cents),
                    "line_items[0][price_data][product_data][name]": f"MOLIPLY API Credits (${amt_usd})",
                },
            )
            if resp.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Stripe Checkout 创建失败: {resp.text[:160]}")
            sess = resp.json()
            checkout_url = str(sess.get("url") or "")
            provider_ref = str(sess.get("id") or "")
            gateway_mode = "live"

    elif method in {"wechat", "alipay"} and settings.epay_url and settings.epay_pid and settings.epay_key:
        epay_type = "wxpay" if method == "wechat" else "alipay"
        params = {
            "pid": settings.epay_pid,
            "type": epay_type,
            "out_trade_no": order_no,
            "notify_url": f"{base}/api/v1/billing/webhook/epay",
            "return_url": f"{base}/workspace?topup=success&order={order_no}",
            "name": f"MOLIPLY API Credits ${amt_usd}",
            "money": f"{amt_cny:.2f}",
            "sitename": "MOLIPLY",
        }
        params["sign"] = _epay_sign(params, settings.epay_key)
        params["sign_type"] = "MD5"
        checkout_url = f"{settings.epay_url.rstrip('/')}/submit.php?{urlencode(params)}"
        qr_data = checkout_url
        gateway_mode = "live"

    elif method == "usdt" and settings.usdt_trc20_address:
        qr_data = f"tron:{settings.usdt_trc20_address}?amount={amt_usd}"
        gateway_mode = "live"
    else:
        qr_data = f"moliply-order:{order_no}:{method}:{amt_cny if currency == 'CNY' else amt_usd}{currency}"

    order = RelayTopupOrder(
        order_no=order_no,
        user_email=user.email,
        target_key_id=body.target_key_id,
        amount_usd=amt_usd,
        amount_cny=amt_cny,
        currency=currency,
        payment_method=method,
        gateway_mode=gateway_mode,
        status="PENDING",
        provider_ref=provider_ref,
        checkout_url=checkout_url,
        qr_data=qr_data,
    )
    db.add(order)
    db.commit()
    db.refresh(order)
    return _serialize_order(order)


@billing_router.get("/billing/orders")
def list_my_orders(user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = (
        db.query(RelayTopupOrder)
        .filter(RelayTopupOrder.user_email == user.email)
        .order_by(RelayTopupOrder.id.desc())
        .limit(30)
        .all()
    )
    return {"orders": [_serialize_order(r) for r in rows]}


@billing_router.get("/billing/orders/{order_no}")
def get_my_order(order_no: str, user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    row = (
        db.query(RelayTopupOrder)
        .filter(RelayTopupOrder.order_no == order_no, RelayTopupOrder.user_email == user.email)
        .first()
    )
    if row is None:
        raise HTTPException(status_code=404, detail="订单不存在")
    return _serialize_order(row, include_plaintext=True)


@billing_router.post("/billing/webhook/stripe")
async def stripe_webhook(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    raw = await request.body()
    sig_header = request.headers.get("stripe-signature") or ""
    if settings.stripe_webhook_secret:
        parts = dict(item.split("=", 1) for item in sig_header.split(",") if "=" in item)
        ts, v1 = parts.get("t", ""), parts.get("v1", "")
        expected = hmac.new(settings.stripe_webhook_secret.encode(), f"{ts}.".encode() + raw, hashlib.sha256).hexdigest()
        if not ts or not v1 or not hmac.compare_digest(expected, v1):
            raise HTTPException(status_code=400, detail="Invalid Stripe signature")

    payload = await request.json()
    if payload.get("type") == "checkout.session.completed":
        obj = payload.get("data", {}).get("object", {})
        order_no = str((obj.get("metadata") or {}).get("order_no") or obj.get("client_reference_id") or "")
        order = db.query(RelayTopupOrder).filter(RelayTopupOrder.order_no == order_no).first()
        if order is not None:
            _fulfill_order_idempotent(db, order, provider_ref=str(obj.get("id") or ""))
    return {"received": True}


@billing_router.api_route("/billing/webhook/epay", methods=["GET", "POST"], response_class=PlainTextResponse)
async def epay_webhook(request: Request, db: Session = Depends(get_db)) -> PlainTextResponse:
    params = dict(request.query_params)
    if request.method == "POST":
        form = await request.form()
        params.update({k: str(v) for k, v in form.items()})

    if settings.epay_key:
        sig = str(params.get("sign") or "")
        expected = _epay_sign(params, settings.epay_key)
        if not sig or not hmac.compare_digest(sig.lower(), expected.lower()):
            return PlainTextResponse("fail", status_code=400)

    if str(params.get("trade_status") or "") == "TRADE_SUCCESS":
        order_no = str(params.get("out_trade_no") or "")
        order = db.query(RelayTopupOrder).filter(RelayTopupOrder.order_no == order_no).first()
        if order is not None:
            _fulfill_order_idempotent(db, order, provider_ref=str(params.get("trade_no") or ""))
    return PlainTextResponse("success")


@billing_router.post("/admin/billing/orders/{order_no}/mark-paid")
def admin_mark_order_paid(
    order_no: str,
    _: dict[str, Any] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    order = db.query(RelayTopupOrder).filter(RelayTopupOrder.order_no == order_no).first()
    if order is None:
        raise HTTPException(status_code=404, detail="Order not found")
    fulfilled = _fulfill_order_idempotent(db, order, provider_ref="admin_confirmed")
    return _serialize_order(fulfilled, include_plaintext=True)
