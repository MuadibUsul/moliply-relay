"""In-site multi-rail billing, top-up checkout & prepaid redeem codes for moliply.com.

Supports:
- WeChat Pay (CNY via Epay / native QR)
- Alipay (CNY via Epay / face-to-face QR)
- International Bank Card / Apple Pay (USD via Stripe Checkout)
- Wise Business hosted payment links with manual USD reconciliation
- USDT TRC20 / ERC20 (USD stablecoin)
- Prepaid Gift Cards & Campaign Redeem Codes (`MOLI-...`, 1-per-user anti-abuse)
"""

from __future__ import annotations

from datetime import timedelta
import hashlib
import json
import hmac
import re
import secrets
import time
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any
from urllib.parse import parse_qsl, urlencode

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import case, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.alerts import send_ops_alert
from app.auth_routes import require_admin, require_user
from app.config import settings
from app.crypto import decrypt_text, encrypt_text
from app.database import get_db
from app.engine import accounting
from app.engine.state_store import state_store
from app.models import (
    RelayApiKey,
    RelayGroup,
    RelayRedeemCode,
    RelayRedeemLog,
    RelaySetting,
    RelayTopupOrder,
    RelayUsageLog,
    RelayUser,
    utcnow,
)

billing_router = APIRouter(prefix="/api/v1", tags=["billing"])

_EPAY_TYPES = {"wechat": "wxpay", "alipay": "alipay"}
_SUPPORTED_METHODS = {*_EPAY_TYPES, "wise", "stripe_card", "usdt"}
_WISE_OPEN_LINK = re.compile(r"https://wise\.com/pay/business/[A-Za-z0-9][A-Za-z0-9._-]{0,127}/?")
_WISE_FIXED_LINK = re.compile(r"https://wise\.com/pay/r/[A-Za-z0-9]{1,128}/?")
_WISE_FIXED_AMOUNT = re.compile(r"[0-9]{1,4}(?:\.[0-9]{1,2})?")
_WISE_REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{2,127}")
_STRIPE_TOLERANCE_SEC = 300
_ENCRYPTED_KEY_PREFIX = "enc:"


class CreateTopupBody(BaseModel):
    amount_usd: float = Field(ge=1.0, le=5000.0)
    payment_method: str = Field(min_length=2, max_length=32)
    target_key_id: int | None = None


class WiseReferenceBody(BaseModel):
    reference: str = Field(min_length=3, max_length=128)


class WiseConfirmationBody(BaseModel):
    provider_ref: str = Field(min_length=3, max_length=128)
    received_amount_usd: Decimal = Field(ge=1, le=5000, decimal_places=2)


class RedeemCodeBody(BaseModel):
    code: str = Field(min_length=4, max_length=64)
    target_key_id: int | None = None


class AdminGenerateRedeemBody(BaseModel):
    amount_usd: float = Field(gt=0.0, le=10000.0)
    count: int = Field(default=1, ge=1, le=200)
    max_uses: int = Field(default=1, ge=1, le=10000)
    valid_days: int | None = Field(default=365, ge=1, le=3650)
    custom_code: str = Field(default="", max_length=64)
    grant_group_slug: str = Field(default="", max_length=48)
    batch_tag: str = Field(default="", max_length=64)
    note: str = Field(default="", max_length=160)


def _epay_sign(params: dict[str, str], secret: str) -> str:
    items = sorted((k, v) for k, v in params.items() if k not in {"sign", "sign_type"} and v != "")
    raw = "&".join(f"{k}={v}" for k, v in items) + secret
    return hashlib.md5(raw.encode("utf-8")).hexdigest()


WISE_SETTING_KEY = "wise_checkout_json"


def _wise_stored(db: Session | None) -> dict[str, str]:
    """Operator-saved Wise link, falling back to `.env` when unset."""
    link = (settings.wise_payment_link or "").strip()
    amount = (settings.wise_fixed_amount_usd or "").strip()
    if db is not None:
        row = db.get(RelaySetting, WISE_SETTING_KEY)
        if row and row.value_enc:
            try:
                stored = json.loads(decrypt_text(row.value_enc))
            except (ValueError, InvalidOperation):
                stored = None
            if isinstance(stored, dict):
                link = str(stored.get("link") or "").strip()
                amount = str(stored.get("fixed_amount_usd") or "").strip()
    return {"link": link, "fixed_amount_usd": amount}


def _wise_checkout_settings(db: Session | None = None) -> tuple[str, Decimal | None]:
    stored = _wise_stored(db)
    link = stored["link"]
    if _WISE_OPEN_LINK.fullmatch(link):
        return link, None
    amount = stored["fixed_amount_usd"]
    if _WISE_FIXED_LINK.fullmatch(link) and _WISE_FIXED_AMOUNT.fullmatch(amount):
        fixed_amount = Decimal(amount)
        if 1 <= fixed_amount <= 5000:
            return link, fixed_amount
    return "", None


def wise_checkout_link(db: Session | None = None) -> str:
    return _wise_checkout_settings(db)[0]


def validate_wise_settings(link: str, fixed_amount: str) -> dict[str, str]:
    """Normalise and validate an operator submission; raises 422 when unusable."""
    link = (link or "").strip()
    fixed = (fixed_amount or "").strip()
    if not link:
        return {"link": "", "fixed_amount_usd": ""}
    if _WISE_OPEN_LINK.fullmatch(link):
        # An open link carries no amount; a stale one would be ignored anyway.
        return {"link": link, "fixed_amount_usd": ""}
    if not _WISE_FIXED_LINK.fullmatch(link):
        raise HTTPException(status_code=422, detail="Wise 链接须为 https://wise.com/pay/business/… 或 https://wise.com/pay/r/…")
    if not _WISE_FIXED_AMOUNT.fullmatch(fixed):
        raise HTTPException(status_code=422, detail="固定金额链接必须同时填写金额（最多两位小数）")
    fixed_amount = Decimal(fixed)
    if not 1 <= fixed_amount <= 5000:
        raise HTTPException(status_code=422, detail="固定金额须在 1 ~ 5000 美元之间")
    return {"link": link, "fixed_amount_usd": f"{fixed_amount:.2f}"}


def save_wise_settings(db: Session, link: str, fixed_amount: str) -> dict[str, str]:
    clean = validate_wise_settings(link, fixed_amount)
    row = db.get(RelaySetting, WISE_SETTING_KEY)
    payload = encrypt_text(json.dumps(clean))
    if row is None:
        db.add(RelaySetting(key=WISE_SETTING_KEY, value_enc=payload))
    else:
        row.value_enc = payload
    db.commit()
    return clean


def payment_settings_view(db: Session) -> dict[str, Any]:
    """Operator-facing snapshot; secrets are masked, never echoed."""
    stored = _wise_stored(db)
    link, fixed = _wise_checkout_settings(db)
    return {
        "wise": {
            "link": stored["link"],
            "fixed_amount_usd": stored["fixed_amount_usd"],
            "live": bool(link),
            "fixed_mode": fixed is not None,
        },
        "stripe": {
            "configured": bool(settings.stripe_secret_key.strip() and settings.stripe_webhook_secret.strip()),
            "secret_set": bool(settings.stripe_secret_key.strip()),
            "webhook_set": bool(settings.stripe_webhook_secret.strip()),
        },
        "usdt": {
            "trc20_set": bool(settings.usdt_trc20_address.strip()),
            "erc20_set": bool(settings.usdt_erc20_address.strip()),
        },
    }


def _wise_reference(raw: str) -> str:
    ref = raw.strip().removeprefix("#").strip()
    if not _WISE_REFERENCE.fullmatch(ref):
        raise HTTPException(status_code=422, detail="使用 Wise 付款凭证上的交易编号 / Enter the Wise transaction reference")
    return ref


def _credit_user_key(
    db: Session,
    *,
    user_email: str,
    credit_usd: Decimal,
    target_key_id: int | None = None,
    label_fallback: str = "Top-Up Key",
    order_no: str = "",
) -> tuple[RelayApiKey, str]:
    """Credit an existing active/exhausted key or mint a new key if the user has none."""
    credit = Decimal(credit_usd).quantize(Decimal("0.000001"))
    eligible = (RelayApiKey.owner_email == user_email, RelayApiKey.status.in_(["ACTIVE", "EXHAUSTED"]))
    candidate = (
        select(RelayApiKey.id)
        .where(*eligible)
        .order_by((RelayApiKey.id == target_key_id).desc(), RelayApiKey.id)
        .limit(1)
    )
    new_limit = RelayApiKey.credit_limit_usd + credit
    while (key_id := db.scalar(candidate)) is not None:
        credited = db.execute(
            update(RelayApiKey)
            .where(RelayApiKey.id == key_id, *eligible)
            .values(
                credit_limit_usd=new_limit,
                status=case(
                    (RelayApiKey.used_usd < new_limit, "ACTIVE"),
                    else_=RelayApiKey.status,
                ),
            )
            .execution_options(synchronize_session=False)
        )
        if credited.rowcount == 1:
            return db.get(RelayApiKey, key_id, populate_existing=True), ""

    row, plaintext = accounting.issue_relay_key(
        db,
        credit_limit_usd=credit,
        label=label_fallback[:120],
        owner_email=user_email,
        order_no=order_no,
        rpm_limit=120 if credit >= Decimal("20") else 60,
    )
    return row, plaintext


def _fulfill_order_idempotent(
    db: Session, order: RelayTopupOrder, *, provider_ref: str = "", allow_cancelled: bool = False,
) -> RelayTopupOrder:
    values = {"status": "PAID", "paid_at": utcnow()}
    if provider_ref:
        values["provider_ref"] = provider_ref[:128]
    payable_statuses = ("PENDING", "CANCELLED") if allow_cancelled else ("PENDING",)
    claimed = db.execute(
        update(RelayTopupOrder)
        .where(RelayTopupOrder.id == order.id, RelayTopupOrder.status.in_(payable_statuses))
        .values(**values)
        .execution_options(synchronize_session=False)
    )
    if claimed.rowcount != 1:
        db.refresh(order)
        return order

    key_row, plaintext = _credit_user_key(
        db,
        user_email=order.user_email,
        credit_usd=Decimal(order.amount_usd),
        target_key_id=order.target_key_id,
        label_fallback=f"Top-Up {order.order_no}",
        order_no=order.order_no,
    )
    order.target_key_id = key_row.id
    order.issued_key_prefix = key_row.key_prefix
    if plaintext:
        order.issued_key_plaintext_once = _ENCRYPTED_KEY_PREFIX + encrypt_text(plaintext)

    db.commit()
    db.refresh(order)
    return order


def _consume_order_key(db: Session, order: RelayTopupOrder) -> str:
    stored = order.issued_key_plaintext_once
    if order.status != "PAID" or not stored.startswith(_ENCRYPTED_KEY_PREFIX):
        return ""

    consumed = db.execute(
        update(RelayTopupOrder)
        .where(
            RelayTopupOrder.id == order.id,
            RelayTopupOrder.status == "PAID",
            RelayTopupOrder.issued_key_plaintext_once == stored,
        )
        .values(issued_key_plaintext_once="")
        .execution_options(synchronize_session=False)
    )
    if consumed.rowcount != 1:
        return ""

    plaintext = decrypt_text(stored.removeprefix(_ENCRYPTED_KEY_PREFIX))
    db.commit()
    return plaintext


def _serialize_order(o: RelayTopupOrder, *, plaintext_key: str = "") -> dict[str, Any]:
    return {
        "order_no": o.order_no,
        "user_email": o.user_email,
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
        "wallet_erc20_address": settings.usdt_erc20_address if o.payment_method == "usdt" else "",
        "provider_ref": o.provider_ref,
        "payment_reference": o.payment_reference,
        "issued_key_prefix": o.issued_key_prefix,
        "plaintext_key": plaintext_key,
        "paid_at": (o.paid_at.isoformat() + "Z") if o.paid_at else None,
        "created_at": o.created_at.isoformat() + "Z",
    }


@billing_router.get("/billing/methods")
def list_billing_methods(db: Session = Depends(get_db)) -> dict[str, Any]:
    epay_ready = bool(settings.epay_url.strip() and settings.epay_pid.strip() and settings.epay_key.strip())
    stripe_ready = bool(settings.stripe_secret_key.strip())
    usdt_ready = bool(settings.usdt_trc20_address.strip() or settings.usdt_erc20_address.strip())
    methods = [
        {
            "id": "wechat",
            "name_zh": "微信支付",
            "name_en": "WeChat Pay",
            "currency": "CNY",
            "badge_zh": "实时汇率 · 扫码秒到" if epay_ready else "扫码下单 · 客服核销",
            "badge_en": "Instant CNY QR" if epay_ready else "Order & Admin Confirm",
            "live": epay_ready,
        },
        {
            "id": "alipay",
            "name_zh": "支付宝",
            "name_en": "Alipay",
            "currency": "CNY",
            "badge_zh": "实时汇率 · 扫码/跳转" if epay_ready else "扫码下单 · 客服核销",
            "badge_en": "Instant CNY Checkout" if epay_ready else "Order & Admin Confirm",
            "live": epay_ready,
        },
        {
            "id": "stripe_card",
            "name_zh": "国际银行卡 / Apple Pay",
            "name_en": "Bank Card / Apple Pay",
            "currency": "USD",
            "badge_zh": "Visa · Mastercard · USD" if stripe_ready else "USD 账单 · 客服核销",
            "badge_en": "Visa · Mastercard · USD" if stripe_ready else "USD Invoice",
            "live": stripe_ready,
        },
        {
            "id": "usdt",
            "name_zh": "USDT (TRC20 / ERC20)",
            "name_en": "USDT (TRC20 / ERC20)",
            "currency": "USD",
            "badge_zh": "美元稳定币 · 0 汇损",
            "badge_en": "USD Stablecoin · Zero FX",
            "live": usdt_ready,
        },
    ]
    if not settings.epay_checkout_enabled:
        methods = [method for method in methods if method["id"] not in _EPAY_TYPES]
    wise_link, wise_fixed_amount = _wise_checkout_settings(db)
    if wise_link:
        wise_method = {
            "id": "wise", "name_zh": "Wise (USD)", "name_en": "Wise (USD)", "currency": "USD",
            "badge_zh": "提交交易编号 · 人工核对", "badge_en": "Payment reference · Manual review", "live": True,
        }
        if wise_fixed_amount is not None:
            wise_method["fixed_amount_usd"] = float(wise_fixed_amount)
            wise_method["badge_zh"] = f"固定 ${wise_fixed_amount:.2f} · 人工核对"
            wise_method["badge_en"] = f"Fixed ${wise_fixed_amount:.2f} · Manual review"
        methods.insert(0, wise_method)
    return {
        "usd_to_cny_rate": float(settings.usd_to_cny_rate),
        "presets_usd": [5, 20, 50, 100],
        "redeem_enabled": True,
        "support_contact": settings.support_contact.strip(),
        "methods": methods,
    }


@billing_router.post("/billing/orders", status_code=201)
async def create_topup_order(
    body: CreateTopupBody,
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    method = body.payment_method.strip().lower()
    if method not in _SUPPORTED_METHODS or (method in _EPAY_TYPES and not settings.epay_checkout_enabled):
        raise HTTPException(status_code=400, detail="不支持的支付方式 / Unsupported payment method")
    wise_link, wise_fixed_amount = _wise_checkout_settings(db) if method == "wise" else ("", None)
    if method == "wise" and not wise_link:
        raise HTTPException(status_code=400, detail="Wise 收款暂未开放 / Wise payments are not available")

    requested_usd = Decimal(str(body.amount_usd))
    if wise_fixed_amount is not None and requested_usd != wise_fixed_amount:
        raise HTTPException(status_code=400, detail=f"Wise 订单金额须为 ${wise_fixed_amount:.2f} / Wise order amount must be ${wise_fixed_amount:.2f}")
    amt_usd = requested_usd.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    amt_cny = (amt_usd * Decimal(str(settings.usd_to_cny_rate))).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    currency = "CNY" if method in _EPAY_TYPES else "USD"
    order_no = f"TOP-{time.strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(3).upper()}"

    if body.target_key_id is not None:
        owned = (
            db.query(RelayApiKey)
            .filter(
                RelayApiKey.id == body.target_key_id,
                RelayApiKey.owner_email == user.email,
                RelayApiKey.status.in_(["ACTIVE", "EXHAUSTED"]),
            )
            .first()
        )
        if owned is None:
            raise HTTPException(status_code=404, detail="目标 API Key 不存在或已吊销")

    checkout_url = ""
    qr_data = ""
    gateway_mode = "pending_config"
    provider_ref = ""
    base = settings.public_base_url.rstrip("/")

    if method == "wise":
        checkout_url = wise_link
        if wise_fixed_amount is None:
            payment_details = urlencode({
                "amount": f"{amt_usd:.2f}",
                "currency": currency,
                "description": f"Moliply order {order_no}",
            })
            checkout_url = f"{wise_link}?{payment_details}"
        gateway_mode = "manual"

    elif method == "stripe_card" and settings.stripe_secret_key.strip():
        cents = int((amt_usd * 100).to_integral_value())
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                "https://api.stripe.com/v1/checkout/sessions",
                auth=(settings.stripe_secret_key.strip(), ""),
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

    elif method in _EPAY_TYPES and settings.epay_url.strip() and settings.epay_pid.strip() and settings.epay_key.strip():
        params = {
            "pid": settings.epay_pid.strip(),
            "type": _EPAY_TYPES[method],
            "out_trade_no": order_no,
            "notify_url": f"{base}/api/v1/billing/webhook/epay",
            "return_url": f"{base}/workspace?topup=success&order={order_no}",
            "name": f"MOLIPLY API Credits ${amt_usd}",
            "money": f"{amt_cny:.2f}",
            "sitename": "MOLIPLY",
        }
        params["sign"] = _epay_sign(params, settings.epay_key.strip())
        params["sign_type"] = "MD5"
        checkout_url = f"{settings.epay_url.strip().rstrip('/')}/submit.php?{urlencode(params)}"
        qr_data = checkout_url
        gateway_mode = "live"

    elif method == "usdt" and (settings.usdt_trc20_address.strip() or settings.usdt_erc20_address.strip()):
        addr = settings.usdt_trc20_address.strip() or settings.usdt_erc20_address.strip()
        qr_data = addr
        gateway_mode = "live"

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


@billing_router.post("/billing/redeem")
def redeem_prepaid_code(
    body: RedeemCodeBody,
    response: Response,
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ok_rl, retry = state_store.check_rpm("redeem", user.email, 12)
    if not ok_rl:
        raise HTTPException(status_code=429, detail=f"兑换尝试过于频繁，请 {max(1, int(retry))} 秒后重试")

    norm_code = body.code.strip().upper()
    row = db.query(RelayRedeemCode).filter(RelayRedeemCode.code == norm_code).first()
    if row is None:
        raise HTTPException(status_code=404, detail="兑换码不存在，请核对后重试")
    if row.status != "ACTIVE" or row.used_count >= row.max_uses:
        raise HTTPException(status_code=400, detail="该兑换码已被使用完或已失效")
    if row.expires_at is not None and row.expires_at <= utcnow():
        raise HTTPException(status_code=400, detail="该兑换码已过期")

    already = (
        db.query(RelayRedeemLog)
        .filter(RelayRedeemLog.code_id == row.id, RelayRedeemLog.user_email == user.email)
        .first()
    )
    if already is not None:
        raise HTTPException(status_code=409, detail="您的账户已兑换过该卡密/活动码，不可重复领取")

    # Atomic increment to prevent race double-spend on last remaining slot
    upd = db.execute(
        update(RelayRedeemCode)
        .where(
            RelayRedeemCode.id == row.id,
            RelayRedeemCode.status == "ACTIVE",
            RelayRedeemCode.used_count < RelayRedeemCode.max_uses,
        )
        .values(
            used_count=RelayRedeemCode.used_count + 1,
            status=case(
                (RelayRedeemCode.used_count + 1 >= RelayRedeemCode.max_uses, "EXHAUSTED"),
                else_="ACTIVE",
            ),
        )
    )
    if (upd.rowcount or 0) == 0:
        db.rollback()
        raise HTTPException(status_code=409, detail="兑换码刚被抢完，请稍后重试")

    credit = Decimal(row.amount_usd).quantize(Decimal("0.000001"))
    key_row, plaintext = _credit_user_key(
        db,
        user_email=user.email,
        credit_usd=credit,
        target_key_id=body.target_key_id,
        label_fallback=f"Redeem {norm_code[:12]}",
        order_no=f"RDM-{norm_code[:16]}",
    )

    promoted_group = ""
    if row.grant_group_slug:
        grp = db.get(RelayGroup, row.grant_group_slug)
        if grp is not None:
            user.group_slug = grp.slug
            db.add(user)
            promoted_group = grp.slug

    db.add(
        RelayRedeemLog(
            code_id=row.id,
            code_str=norm_code,
            user_email=user.email,
            target_key_id=key_row.id,
            amount_usd=credit,
        )
    )
    # Also record a PAID ledger order so it appears cleanly in user & admin billing history
    ord_no = f"RDM-{time.strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(2).upper()}"
    db.add(
        RelayTopupOrder(
            order_no=ord_no,
            user_email=user.email,
            target_key_id=key_row.id,
            amount_usd=credit,
            amount_cny=Decimal("0.00"),
            currency="USD",
            payment_method="redeem_code",
            gateway_mode="redeem",
            status="PAID",
            provider_ref=norm_code,
            issued_key_prefix=key_row.key_prefix,
            paid_at=utcnow(),
        )
    )
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    rem = max(Decimal("0"), Decimal(key_row.credit_limit_usd) - Decimal(key_row.used_usd))
    return {
        "ok": True,
        "code": norm_code,
        "credited_usd": float(credit),
        "key_id": key_row.id,
        "key_prefix": key_row.key_prefix,
        "plaintext_key": plaintext,
        "key_remaining_usd": float(rem),
        "promoted_group": promoted_group,
    }


@billing_router.get("/billing/orders")
def list_my_orders(user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = (
        db.query(RelayTopupOrder)
        .filter(RelayTopupOrder.user_email == user.email)
        .order_by(RelayTopupOrder.id.desc())
        .limit(50)
        .all()
    )
    return {"orders": [_serialize_order(r) for r in rows]}


@billing_router.get("/billing/orders/{order_no}")
def get_my_order(
    order_no: str,
    response: Response,
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = (
        db.query(RelayTopupOrder)
        .filter(RelayTopupOrder.order_no == order_no, RelayTopupOrder.user_email == user.email)
        .first()
    )
    if row is None:
        raise HTTPException(status_code=404, detail="订单不存在")
    response.headers["Cache-Control"] = "no-store"
    return _serialize_order(row, plaintext_key=_consume_order_key(db, row))


@billing_router.post("/billing/orders/{order_no}/cancel")
def cancel_my_order(order_no: str, user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    row = (
        db.query(RelayTopupOrder)
        .filter(RelayTopupOrder.order_no == order_no, RelayTopupOrder.user_email == user.email)
        .first()
    )
    if row is None:
        raise HTTPException(status_code=404, detail="订单不存在")
    changed = db.execute(
        update(RelayTopupOrder)
        .where(
            RelayTopupOrder.id == row.id, RelayTopupOrder.status == "PENDING",
            or_(RelayTopupOrder.payment_method != "wise", RelayTopupOrder.payment_reference == ""),
        )
        .values(status="CANCELLED")
        .execution_options(synchronize_session=False)
    )
    if changed.rowcount != 1:
        db.refresh(row)
        if row.payment_method == "wise" and row.status == "PENDING" and row.payment_reference:
            raise HTTPException(status_code=409, detail="Wise 付款凭证已提交。如需取消，请联系客服。")
        raise HTTPException(status_code=400, detail="仅待支付订单可取消")
    db.commit()
    return {"order_no": order_no, "status": "CANCELLED"}


@billing_router.post("/billing/orders/{order_no}/wise-reference")
def submit_wise_reference(
    order_no: str,
    body: WiseReferenceBody,
    response: Response,
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = db.query(RelayTopupOrder).filter_by(order_no=order_no, user_email=user.email, payment_method="wise").first()
    if row is None:
        raise HTTPException(status_code=404, detail="Wise 订单不存在")
    ref = _wise_reference(body.reference)
    changed = db.execute(
        update(RelayTopupOrder)
        .where(RelayTopupOrder.id == row.id, RelayTopupOrder.status == "PENDING")
        .values(payment_reference=ref)
        .execution_options(synchronize_session=False)
    )
    if changed.rowcount != 1:
        raise HTTPException(status_code=409, detail="订单已结束，无法更新付款凭证")
    # Keep the submission snapshot even if staff confirms payment just after commit.
    db.refresh(row)
    db.commit()
    send_ops_alert(
        "Wise 充值待核销提醒",
        f"订单 {row.order_no}（${row.amount_usd:.2f} USD，客户 {row.user_email}）已提交 Wise 交易编号：{ref}，请前往后台核对入账。",
        severity="info",
        dedup_key=f"wise:ref:{row.order_no}:{ref}",
        cooldown_seconds=300,
    )
    response.headers["Cache-Control"] = "no-store"
    return _serialize_order(row)


@billing_router.post("/billing/webhook/stripe")
async def stripe_webhook(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    secret = settings.stripe_webhook_secret.strip()
    if not secret:
        raise HTTPException(status_code=503, detail="Stripe webhook secret is not configured")

    raw = await request.body()
    sig_header = request.headers.get("stripe-signature") or ""
    parts = dict(item.split("=", 1) for item in sig_header.split(",") if "=" in item)
    ts, v1 = parts.get("t", ""), parts.get("v1", "")
    if not ts.isdigit() or not v1:
        raise HTTPException(status_code=400, detail="Invalid Stripe signature header")
    if abs(int(time.time()) - int(ts)) > _STRIPE_TOLERANCE_SEC:
        raise HTTPException(status_code=400, detail="Stripe webhook timestamp out of tolerance")

    expected = hmac.new(secret.encode(), f"{ts}.".encode() + raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, v1):
        raise HTTPException(status_code=400, detail="Invalid Stripe signature")

    payload = await request.json()
    if payload.get("type") in {"checkout.session.completed", "checkout.session.async_payment_succeeded"}:
        obj = payload.get("data", {}).get("object", {})
        if obj.get("payment_status") != "paid":
            return {"received": True, "ignored": "unpaid"}
        order_no = str((obj.get("metadata") or {}).get("order_no") or obj.get("client_reference_id") or "")
        order = db.query(RelayTopupOrder).filter(RelayTopupOrder.order_no == order_no).first()
        if (
            order is not None
            and order.status == "PENDING"
            and order.payment_method == "stripe_card"
            and order.gateway_mode == "live"
            and order.provider_ref
            and obj.get("id") == order.provider_ref
            and order.currency == "USD"
            and obj.get("currency") == "usd"
            and type(obj.get("amount_total")) is int
            and obj["amount_total"] == order.amount_usd * 100
        ):
            _fulfill_order_idempotent(db, order)
    return {"received": True}


@billing_router.api_route("/billing/webhook/epay", methods=["GET", "POST"], response_class=PlainTextResponse)
async def epay_webhook(request: Request, db: Session = Depends(get_db)) -> PlainTextResponse:
    epay_secret = settings.epay_key.strip()
    if not epay_secret:
        return PlainTextResponse("fail", status_code=503)

    params = dict(request.query_params)
    if request.method == "POST":
        content_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
        if content_type != "application/x-www-form-urlencoded":
            return PlainTextResponse("fail", status_code=415)
        raw_form = await request.body()
        if len(raw_form) > 8192:
            return PlainTextResponse("fail", status_code=413)
        try:
            params.update(parse_qsl(raw_form.decode("utf-8"), keep_blank_values=True, errors="strict", max_num_fields=64))
        except ValueError:
            return PlainTextResponse("fail", status_code=400)

    sig = str(params.get("sign") or "")
    expected = _epay_sign(params, epay_secret)
    if not sig or not hmac.compare_digest(sig.lower(), expected.lower()):
        return PlainTextResponse("fail", status_code=400)

    if settings.epay_pid.strip() and str(params.get("pid") or "").strip() != settings.epay_pid.strip():
        return PlainTextResponse("fail", status_code=400)

    if str(params.get("trade_status") or "") == "TRADE_SUCCESS":
        order_no = str(params.get("out_trade_no") or "")
        order = db.query(RelayTopupOrder).filter(RelayTopupOrder.order_no == order_no).first()
        if order is not None and order.status == "PENDING":
            expected_type = _EPAY_TYPES.get(order.payment_method)
            if not expected_type or order.currency != "CNY" or params.get("type") not in {None, "", expected_type}:
                return PlainTextResponse("fail", status_code=400)
            try:
                paid_cny = Decimal(params.get("money") or "")
            except InvalidOperation:
                return PlainTextResponse("fail", status_code=400)
            if not paid_cny.is_finite() or paid_cny != order.amount_cny:
                return PlainTextResponse("fail", status_code=400)
            _fulfill_order_idempotent(db, order, provider_ref=str(params.get("trade_no") or ""))
    return PlainTextResponse("success")


# --- Admin Billing & Redeem Code Operations ----------------------------------

@billing_router.get("/admin/billing/orders")
def admin_list_orders(
    status: str = Query(default=""),
    limit: int = Query(default=100, ge=1, le=300),
    order_no: str = Query(default="", max_length=64),
    wise_review: bool = False,
    _: dict[str, Any] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    q = db.query(RelayTopupOrder)
    if status.strip():
        q = q.filter(RelayTopupOrder.status == status.strip().upper())
    if order_no.strip():
        q = q.filter(RelayTopupOrder.order_no == order_no.strip())
    if wise_review:
        q = q.filter_by(payment_method="wise", status="PENDING").filter(RelayTopupOrder.payment_reference != "")
    order_by = RelayTopupOrder.id.asc() if wise_review else RelayTopupOrder.id.desc()
    rows = q.order_by(order_by).limit(limit).all()
    return {"orders": [_serialize_order(r) for r in rows]}


@billing_router.post("/admin/billing/orders/{order_no}/wise-cancel")
def admin_cancel_wise_order(
    order_no: str,
    _: dict[str, Any] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    order = db.query(RelayTopupOrder).filter_by(order_no=order_no, payment_method="wise").first()
    if order is None:
        raise HTTPException(status_code=404, detail="Wise 订单不存在")
    result = db.execute(
        update(RelayTopupOrder)
        .where(RelayTopupOrder.id == order.id, RelayTopupOrder.status == "PENDING")
        .values(status="CANCELLED")
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        db.refresh(order)
        if order.status != "CANCELLED":
            raise HTTPException(status_code=409, detail="仅待处理的 Wise 订单可取消")
    db.commit()
    return {"order_no": order_no, "status": "CANCELLED"}


@billing_router.post("/admin/billing/orders/{order_no}/mark-paid")
def admin_mark_order_paid(
    order_no: str,
    body: WiseConfirmationBody | None = None,
    _: dict[str, Any] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    order = db.query(RelayTopupOrder).filter(RelayTopupOrder.order_no == order_no).first()
    if order is None:
        raise HTTPException(status_code=404, detail="Order not found")
    if order.payment_method == "wise":
        if body is None:
            raise HTTPException(status_code=422, detail="请输入已核实的 Wise 交易编号和美元原始金额")
        if order.currency != "USD" or body.received_amount_usd != order.amount_usd:
            raise HTTPException(status_code=422, detail="Wise 付款原始金额须与订单美元金额一致")
        verified_ref = _wise_reference(body.provider_ref).upper()
        try:
            fulfilled = _fulfill_order_idempotent(db, order, provider_ref=verified_ref, allow_cancelled=True)
        except IntegrityError:
            db.rollback()
            if db.query(RelayTopupOrder.id).filter_by(payment_method="wise", provider_ref=verified_ref).first():
                raise HTTPException(status_code=409, detail="此 Wise 交易已用于其他订单") from None
            raise
        if fulfilled.status == "PAID" and fulfilled.provider_ref != verified_ref:
            raise HTTPException(status_code=409, detail="订单已通过另一笔 Wise 交易确认")
    else:
        fulfilled = _fulfill_order_idempotent(db, order, provider_ref="" if order.provider_ref else "admin_confirmed")
    if fulfilled.status != "PAID":
        raise HTTPException(status_code=400, detail="Only pending orders can be marked paid")
    return _serialize_order(fulfilled)


@billing_router.get("/admin/billing/redeem-codes")
def admin_list_redeem_codes(
    limit: int = Query(default=100, ge=1, le=500),
    _: dict[str, Any] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.query(RelayRedeemCode).order_by(RelayRedeemCode.id.desc()).limit(limit).all()
    return {
        "codes": [
            {
                "id": r.id,
                "code": r.code,
                "batch_tag": r.batch_tag,
                "amount_usd": float(r.amount_usd),
                "grant_group_slug": r.grant_group_slug,
                "max_uses": r.max_uses,
                "used_count": r.used_count,
                "status": r.status,
                "note": r.note,
                "expires_at": r.expires_at.isoformat() + "Z" if r.expires_at else None,
                "created_at": r.created_at.isoformat() + "Z",
            }
            for r in rows
        ]
    }


@billing_router.post("/admin/billing/redeem-codes", status_code=201)
def admin_create_redeem_codes(
    body: AdminGenerateRedeemBody,
    _: dict[str, Any] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    amt = Decimal(str(body.amount_usd)).quantize(Decimal("0.000001"))
    exp = utcnow() + timedelta(days=body.valid_days) if body.valid_days else None
    grp_slug = body.grant_group_slug.strip().lower()
    if grp_slug and db.get(RelayGroup, grp_slug) is None:
        raise HTTPException(status_code=404, detail=f"分组 {grp_slug} 不存在")

    created_codes: list[str] = []
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

    if body.custom_code.strip():
        if body.count != 1:
            raise HTTPException(status_code=400, detail="指定自定义优惠码时生成数量必须为 1")
        cc = body.custom_code.strip().upper()
        if db.query(RelayRedeemCode).filter(RelayRedeemCode.code == cc).first():
            raise HTTPException(status_code=409, detail=f"兑换码 {cc} 已存在")
        db.add(
            RelayRedeemCode(
                code=cc,
                batch_tag=body.batch_tag.strip(),
                amount_usd=amt,
                grant_group_slug=grp_slug,
                max_uses=body.max_uses,
                note=body.note.strip(),
                expires_at=exp,
            )
        )
        created_codes.append(cc)
    else:
        batch = body.batch_tag.strip() or f"BATCH-{time.strftime('%Y%m%d-%H%M')}"
        for _ in range(body.count):
            for _ in range(10):
                seg = lambda: "".join(secrets.choice(alphabet) for _ in range(4))
                cand = f"MOLI-{seg()}-{seg()}-{seg()}"
                if not db.query(RelayRedeemCode).filter(RelayRedeemCode.code == cand).first():
                    break
            db.add(
                RelayRedeemCode(
                    code=cand,
                    batch_tag=batch,
                    amount_usd=amt,
                    grant_group_slug=grp_slug,
                    max_uses=body.max_uses,
                    note=body.note.strip(),
                    expires_at=exp,
                )
            )
            created_codes.append(cand)

    db.commit()
    return {"created_count": len(created_codes), "amount_usd": float(amt), "codes": created_codes}


@billing_router.get("/billing/cache-savings")
def get_cache_savings(
    days: str = Query(default="30", max_length=16),
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Aggregate prompt cache hit rate and estimated USD savings for the signed-in user."""
    raw_days = (days or "30").strip().lower()
    period_days: int | str
    since = None
    if raw_days == "all":
        period_days = "all"
    elif raw_days in {"7", "30"} or (raw_days.isdigit() and 1 <= int(raw_days) <= 3650):
        num_days = int(raw_days)
        period_days = num_days
        since = utcnow() - timedelta(days=num_days)
    else:
        raise HTTPException(status_code=422, detail="days must be 7, 30, or all")

    key_ids = [
        int(row[0])
        for row in db.query(RelayApiKey.id).filter(RelayApiKey.owner_email == user.email).all()
    ]
    if not key_ids:
        return {
            "cache_hit_rate": 0.0,
            "total_cache_read_tokens": 0,
            "total_cache_creation_tokens": 0,
            "total_input_tokens": 0,
            "saved_amount_usd": 0.0,
            "period_days": period_days,
        }

    q = db.query(
        func.coalesce(func.sum(RelayUsageLog.input_tokens), 0),
        func.coalesce(func.sum(RelayUsageLog.cache_read_tokens), 0),
        func.coalesce(func.sum(RelayUsageLog.cache_creation_tokens), 0),
        func.coalesce(func.sum(RelayUsageLog.saved_amount_usd), 0),
    ).filter(RelayUsageLog.api_key_id.in_(key_ids))
    if since is not None:
        q = q.filter(RelayUsageLog.created_at >= since)
    row = q.first()

    uncached_in = max(0, int(row[0] or 0)) if row else 0
    cache_read = max(0, int(row[1] or 0)) if row else 0
    cache_create = max(0, int(row[2] or 0)) if row else 0
    saved_usd = Decimal(str(row[3] or 0)).quantize(Decimal("0.000001")) if row else Decimal("0.000000")

    # RelayUsageLog.input_tokens stores disjoint uncached input tokens across all protocols
    # (OpenAI/Gemini cached tokens are subtracted on ingest; Anthropic input_tokens is already uncached).
    total_input = uncached_in + cache_read + cache_create
    hit_rate = round(min(100.0, max(0.0, (cache_read / total_input) * 100.0)), 2) if total_input > 0 else 0.0

    return {
        "cache_hit_rate": hit_rate,
        "total_cache_read_tokens": cache_read,
        "total_cache_creation_tokens": cache_create,
        "total_input_tokens": total_input,
        "saved_amount_usd": float(saved_usd),
        "period_days": period_days,
    }


@billing_router.post("/admin/billing/redeem-codes/{code_id}/disable")
def admin_disable_redeem_code(
    code_id: int,
    _: dict[str, Any] = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = db.get(RelayRedeemCode, code_id)
    if row is None:
        raise HTTPException(status_code=404, detail="兑换码不存在")
    row.status = "DISABLED"
    db.add(row)
    db.commit()
    return {"id": row.id, "status": row.status}


@billing_router.get("/billing/monthly-invoice")
def get_monthly_invoice(
    month: str = Query(default="", max_length=7),
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Generate a structured monthly usage invoice summary (for enterprise reimbursement / PDF print)."""
    from datetime import datetime

    now = utcnow()
    target = (month or now.strftime("%Y-%m")).strip()
    if len(target) != 7 or target[4] != "-" or not target[:4].isdigit() or not target[5:].isdigit():
        raise HTTPException(status_code=422, detail="month 格式必须为 YYYY-MM")
    yr, mo = int(target[:4]), int(target[5:])
    if not (2020 <= yr <= 2100 and 1 <= mo <= 12):
        raise HTTPException(status_code=422, detail="month 日期超出有效范围")
    start_dt = datetime(yr, mo, 1)
    end_dt = datetime(yr + (1 if mo == 12 else 0), 1 if mo == 12 else mo + 1, 1)

    key_ids = [
        int(r[0]) for r in db.query(RelayApiKey.id).filter(RelayApiKey.owner_email == user.email).all()
    ]
    items: list[dict[str, Any]] = []
    total_requests = 0
    total_cost = Decimal("0")
    total_saved = Decimal("0")
    if key_ids:
        rows = (
            db.query(
                RelayUsageLog.model,
                func.count(RelayUsageLog.id),
                func.coalesce(func.sum(RelayUsageLog.input_tokens), 0),
                func.coalesce(func.sum(RelayUsageLog.output_tokens), 0),
                func.coalesce(func.sum(RelayUsageLog.cache_read_tokens), 0),
                func.coalesce(func.sum(RelayUsageLog.cost_usd), 0),
                func.coalesce(func.sum(RelayUsageLog.saved_amount_usd), 0),
            )
            .filter(
                RelayUsageLog.api_key_id.in_(key_ids),
                RelayUsageLog.created_at >= start_dt,
                RelayUsageLog.created_at < end_dt,
            )
            .group_by(RelayUsageLog.model)
            .order_by(func.sum(RelayUsageLog.cost_usd).desc())
            .all()
        )
        for m, cnt, in_t, out_t, cr_t, c_usd, s_usd in rows:
            c_dec = Decimal(str(c_usd or 0)).quantize(Decimal("0.000001"))
            s_dec = Decimal(str(s_usd or 0)).quantize(Decimal("0.000001"))
            total_requests += int(cnt or 0)
            total_cost += c_dec
            total_saved += s_dec
            items.append({
                "model": str(m),
                "requests": int(cnt or 0),
                "input_tokens": int(in_t or 0),
                "output_tokens": int(out_t or 0),
                "cache_read_tokens": int(cr_t or 0),
                "cost_usd": float(c_dec),
                "saved_usd": float(s_dec),
            })

    return {
        "invoice_no": f"INV-{yr}{mo:02d}-{user.id:05d}",
        "issuer": "Mosiken LLC · MOLIPLY AI API Gateway",
        "customer_email": user.email,
        "billing_month": target,
        "generated_at_utc": now.isoformat() + "Z",
        "total_requests": total_requests,
        "total_cost_usd": round(float(total_cost), 4),
        "total_saved_usd": round(float(total_saved), 4),
        "items": items,
    }
