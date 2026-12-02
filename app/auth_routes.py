"""Customer auth (Email + Google/GitHub OAuth2) & self-service Relay Key routes for moliply.com."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections import defaultdict
from datetime import timedelta
from decimal import Decimal
from typing import Any
from urllib.parse import quote, urlencode

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import settings
from app.crypto import create_jwt, decode_jwt, decrypt_text, hash_password, verify_password
from app.database import get_db
from app.engine import accounting
from app.engine.state_store import state_store
from app.models import RelayApiKey, RelaySetting, RelayUsageLog, RelayUser, utcnow

router = APIRouter(prefix="/api/v1", tags=["auth"])

_DISPOSABLE = {
    "mailinator.com",
    "guerrillamail.com",
    "10minutemail.com",
    "tempmail.com",
    "temp-mail.org",
    "yopmail.com",
    "trashmail.com",
    "sharklasers.com",
    "guerrillamailblock.com",
    "grr.la",
    "pokemail.net",
    "spam4.me",
    "dispostable.com",
    "maildrop.cc",
    "mailnesia.com",
    "fakeinbox.com",
    "throwawaymail.com",
    "getnada.com",
    "nada.email",
    "mohmal.com",
    "emailondeck.com",
    "mintemail.com",
    "tempail.com",
    "burnermail.io",
    "33mail.com",
    "moakt.com",
    "tmail.ws",
    "linshiyouxiang.net",
    "bccto.me",
    "chacuo.net",
}


class AuthBody(BaseModel):
    email: str = Field(default="", max_length=160)
    password: str = Field(default="", max_length=128)
    turnstile_token: str = Field(default="", max_length=2048)


class AdminLoginBody(BaseModel):
    username: str
    password: str


def _bearer(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        return ""
    return authorization.split(" ", 1)[1].strip()


def require_user(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> RelayUser:
    tok = _bearer(authorization)
    claims = decode_jwt(tok) if tok else None
    if not claims or claims.get("role") != "user":
        raise HTTPException(status_code=401, detail="请先登录账户")
    user = db.query(RelayUser).filter(RelayUser.email == str(claims.get("sub") or "")).first()
    if user is None:
        raise HTTPException(status_code=401, detail="用户不存在或会话已失效")
    return user


def require_admin(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    tok = _bearer(authorization)
    claims = decode_jwt(tok) if tok else None
    if not claims or claims.get("role") != "admin":
        raise HTTPException(status_code=401, detail="需要管理员权限")
    return claims


@router.post("/admin/login")
def admin_login(body: AdminLoginBody) -> dict[str, Any]:
    if not (
        hmac.compare_digest(body.username.strip(), settings.admin_username)
        and hmac.compare_digest(body.password, settings.admin_password)
    ):
        raise HTTPException(status_code=401, detail="管理员账号或密码错误")
    token, ttl = create_jwt(settings.admin_username, role="admin", ttl_seconds=86400)
    return {"token": token, "expires_in": ttl, "username": settings.admin_username}


@router.get("/auth/providers")
def auth_providers() -> dict[str, Any]:
    return {
        "google": bool(settings.google_oauth_client_id and settings.google_oauth_client_secret),
        "github": bool(settings.github_oauth_client_id and settings.github_oauth_client_secret),
        "email_register": True,
        "turnstile_enabled": bool(settings.turnstile_secret_key.strip()),
        "turnstile_site_key": settings.turnstile_site_key.strip(),
    }


def _client_ip(request: Request) -> str:
    xff = (request.headers.get("x-forwarded-for") or "").split(",", 1)[0].strip()
    if xff:
        return xff[:64]
    xri = (request.headers.get("x-real-ip") or "").strip()
    if xri:
        return xri[:64]
    return (request.client.host if request.client else "127.0.0.1")[:64]


def _check_auth_ip_rate(request: Request, action: str) -> None:
    lim = int(settings.auth_ip_rpm_limit or 20)
    if lim <= 0:
        return
    ip = _client_ip(request)
    ok, retry = state_store.check_rpm(f"auth_{action}", ip, lim)
    if not ok:
        raise HTTPException(
            status_code=429,
            detail=f"操作过于频繁，请在 {max(1, int(retry))} 秒后重试",
            headers={"Retry-After": str(max(1, int(retry)))},
        )


def _is_disposable_domain(domain: str, db: Session | None = None) -> bool:
    d = domain.strip().lower()
    blocked = set(_DISPOSABLE)
    if settings.disposable_domains_extra.strip():
        blocked.update(x.strip().lower() for x in settings.disposable_domains_extra.split(",") if x.strip())
    if db is not None:
        row = db.get(RelaySetting, "disposable_domains")
        if row and row.value_enc:
            try:
                raw = decrypt_text(row.value_enc)
                blocked.update(x.strip().lower() for x in raw.split(",") if x.strip())
            except Exception:  # noqa: BLE001
                pass
    if d in blocked:
        return True
    return any(d.endswith("." + b) for b in blocked)


def _post_turnstile_siteverify(secret: str, token: str, remote_ip: str) -> dict[str, Any]:
    with httpx.Client(timeout=8.0) as client:
        resp = client.post(
            "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            data={"secret": secret, "response": token, "remoteip": remote_ip},
        )
    return resp.json()


def _verify_turnstile_if_enabled(token: str, remote_ip: str) -> None:
    secret = settings.turnstile_secret_key.strip()
    if not secret:
        return
    if not token.strip():
        raise HTTPException(status_code=400, detail="请先完成人机安全验证 (Turnstile)")
    try:
        data = _post_turnstile_siteverify(secret, token.strip(), remote_ip)
        if not data.get("success"):
            raise HTTPException(status_code=400, detail="人机验证未通过，请刷新重试")
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail="人机验证服务暂时不可用，请稍后重试") from exc


def _validate_credentials(
    raw_email: str,
    raw_password: str,
    *,
    check_disposable: bool = False,
    db: Session | None = None,
) -> tuple[str, str]:
    email = (raw_email or "").strip().lower()
    password = raw_password or ""
    if not email or "@" not in email:
        raise HTTPException(status_code=400, detail="请输入有效的邮箱地址（例如 name@example.com）")
    local, _, domain = email.partition("@")
    if not local or "." not in domain or domain.startswith(".") or domain.endswith("."):
        raise HTTPException(status_code=400, detail="邮箱格式不正确，请检查后重试")
    if check_disposable and _is_disposable_domain(domain, db=db):
        raise HTTPException(status_code=400, detail="请使用非临时邮箱地址注册")
    if len(password) < 6:
        raise HTTPException(status_code=400, detail="密码长度至少需要 6 位字符")
    return email, password


@router.post("/auth/register", status_code=201)
def register(body: AuthBody, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    _check_auth_ip_rate(request, "register")
    _verify_turnstile_if_enabled(body.turnstile_token, _client_ip(request))
    email, password = _validate_credentials(body.email, body.password, check_disposable=True, db=db)
    existing = db.query(RelayUser).filter(RelayUser.email == email).first()
    if existing is not None:
        if verify_password(password, existing.password_hash):
            existing.last_login_at = utcnow()
            db.add(existing)
            db.commit()
            token, ttl = create_jwt(existing.email, role="user")
            return {"token": token, "expires_in": ttl, "email": existing.email}
        raise HTTPException(status_code=409, detail="该邮箱已注册，请点击上方「登录」输入原密码")
    user = RelayUser(email=email, password_hash=hash_password(password), last_login_at=utcnow())
    db.add(user)
    db.commit()
    token, ttl = create_jwt(user.email, role="user")
    return {"token": token, "expires_in": ttl, "email": user.email}


@router.post("/auth/login")
def login(body: AuthBody, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    _check_auth_ip_rate(request, "login")
    email = (body.email or "").strip().lower()
    password = body.password or ""
    if not email or "@" not in email:
        raise HTTPException(status_code=400, detail="请输入注册时使用的邮箱地址")
    if not password:
        raise HTTPException(status_code=400, detail="请输入登录密码")
    user = db.query(RelayUser).filter(RelayUser.email == email).first()
    if user is None:
        raise HTTPException(status_code=401, detail="该邮箱尚未注册，请点击上方「注册账户」创建")
    if user.status != "ACTIVE":
        raise HTTPException(status_code=403, detail="该账户已被风控限制登录，请联系管理员")
    if not verify_password(password, user.password_hash):
        raise HTTPException(status_code=401, detail="密码不正确，请检查后重试")
    user.last_login_at = utcnow()
    db.add(user)
    db.commit()
    token, ttl = create_jwt(user.email, role="user")
    return {"token": token, "expires_in": ttl, "email": user.email}


@router.get("/auth/me")
def me(user: RelayUser = Depends(require_user)) -> dict[str, Any]:
    return {"id": user.id, "email": user.email, "created_at": user.created_at.isoformat() + "Z"}


def _sign_state(provider: str, next_path: str) -> str:
    safe_next = next_path if (next_path.startswith("/") and not next_path.startswith("//")) else "/"
    raw = json.dumps({"p": provider, "n": safe_next, "exp": int(time.time()) + 600, "r": secrets.token_hex(6)}).encode()
    b64 = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    sig = hmac.new(settings.secret_key.encode(), b64.encode(), hashlib.sha256).digest()
    return f"{b64}.{base64.urlsafe_b64encode(sig).rstrip(b'=').decode()}"


def _verify_state(state: str, provider: str) -> str:
    if "." not in state:
        raise HTTPException(status_code=400, detail="invalid state")
    b64, _, sig_b64 = state.partition(".")
    exp_sig = hmac.new(settings.secret_key.encode(), b64.encode(), hashlib.sha256).digest()
    pad_s = "=" * (-len(sig_b64) % 4)
    if not hmac.compare_digest(exp_sig, base64.urlsafe_b64decode(sig_b64 + pad_s)):
        raise HTTPException(status_code=400, detail="bad state signature")
    pad_b = "=" * (-len(b64) % 4)
    obj = json.loads(base64.urlsafe_b64decode(b64 + pad_b))
    if obj.get("p") != provider or int(obj.get("exp") or 0) <= int(time.time()):
        raise HTTPException(status_code=400, detail="state expired")
    return str(obj.get("n") or "/")


@router.get("/auth/oauth/{provider}/start")
def oauth_start(provider: str, next: str = Query(default="/")) -> RedirectResponse:
    p = provider.strip().lower()
    base = settings.public_base_url.rstrip("/")
    redir = f"{base}/api/v1/auth/oauth/{p}/callback"
    st = _sign_state(p, next)
    if p == "google" and settings.google_oauth_client_id and settings.google_oauth_client_secret:
        qs = urlencode({"client_id": settings.google_oauth_client_id, "redirect_uri": redir, "response_type": "code", "scope": "openid email profile", "state": st})
        return RedirectResponse(f"https://accounts.google.com/o/oauth2/v2/auth?{qs}", status_code=302)
    if p == "github" and settings.github_oauth_client_id and settings.github_oauth_client_secret:
        qs = urlencode({"client_id": settings.github_oauth_client_id, "redirect_uri": redir, "scope": "read:user user:email", "state": st})
        return RedirectResponse(f"https://github.com/login/oauth/authorize?{qs}", status_code=302)
    raise HTTPException(status_code=503, detail=f"{p} OAuth 未配置")


@router.get("/auth/oauth/{provider}/callback")
def oauth_callback(provider: str, code: str = "", state: str = "", db: Session = Depends(get_db)) -> RedirectResponse:
    p = provider.strip().lower()
    base = settings.public_base_url.rstrip("/")
    redir = f"{base}/api/v1/auth/oauth/{p}/callback"
    try:
        next_path = _verify_state(state, p)
        with httpx.Client(timeout=12.0) as client:
            if p == "google":
                tok = client.post("https://oauth2.googleapis.com/token", data={"client_id": settings.google_oauth_client_id, "client_secret": settings.google_oauth_client_secret, "code": code, "grant_type": "authorization_code", "redirect_uri": redir}).json().get("access_token")
                info = client.get("https://openidconnect.googleapis.com/v1/userinfo", headers={"Authorization": f"Bearer {tok}"}).json()
                if not info.get("email") or not info.get("email_verified"):
                    raise ValueError("Google 邮箱未验证")
                email = str(info["email"]).strip().lower()
            else:
                tok = client.post("https://github.com/login/oauth/access_token", headers={"Accept": "application/json"}, data={"client_id": settings.github_oauth_client_id, "client_secret": settings.github_oauth_client_secret, "code": code, "redirect_uri": redir}).json().get("access_token")
                emails = client.get("https://api.github.com/user/emails", headers={"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json"}).json()
                verified = [e for e in (emails if isinstance(emails, list) else []) if e.get("verified") and e.get("email")]
                primary = [e for e in verified if e.get("primary")]
                if not (primary or verified):
                    raise ValueError("GitHub 邮箱未验证")
                email = str((primary or verified)[0]["email"]).strip().lower()

        user = db.query(RelayUser).filter(RelayUser.email == email).first()
        if user is None:
            user = RelayUser(email=email, password_hash=hash_password(secrets.token_urlsafe(24)), oauth_provider=p, last_login_at=utcnow())
        else:
            user.last_login_at = utcnow()
        db.add(user)
        db.commit()
        jwt_tok, _ = create_jwt(user.email, role="user")
        return RedirectResponse(f"{base}{next_path}#oauth_token={quote(jwt_tok)}&oauth_email={quote(user.email)}", status_code=302)
    except Exception as exc:  # noqa: BLE001
        return RedirectResponse(f"{base}/#oauth_error={quote(str(exc)[:120])}", status_code=302)


@router.get("/auth/my-relay-keys")
def my_relay_keys(user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    keys = db.query(RelayApiKey).filter(RelayApiKey.owner_email == user.email).order_by(RelayApiKey.id.desc()).all()
    key_ids = [k.id for k in keys]
    logs = (
        db.query(RelayUsageLog).filter(RelayUsageLog.api_key_id.in_(key_ids)).order_by(RelayUsageLog.id.desc()).limit(30).all()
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


@router.post("/auth/my-relay-keys/split", status_code=201)
def split_my_key(payload: dict[str, Any], user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    src_id = int(payload.get("source_key_id") or 0)
    amount = Decimal(str(payload.get("amount_usd") or "0")).quantize(Decimal("0.000001"))
    label = str(payload.get("label") or "子项目 Key").strip()[:120]
    if amount < Decimal("0.50"):
        raise HTTPException(status_code=400, detail="子 Key 分配额度最低 $0.50")
    src = db.query(RelayApiKey).filter(RelayApiKey.id == src_id, RelayApiKey.owner_email == user.email, RelayApiKey.status == "ACTIVE").first()
    if src is None:
        raise HTTPException(status_code=404, detail="未找到可用的来源 Key")
    avail = Decimal(src.credit_limit_usd) - Decimal(src.used_usd) - Decimal(src.reserved_usd)
    if avail < amount:
        raise HTTPException(status_code=400, detail=f"来源 Key 余额不足（当前剩余 ${avail:.2f}）")
    src.credit_limit_usd = Decimal(src.credit_limit_usd) - amount
    db.add(src)
    row, plaintext = accounting.issue_relay_key(
        db,
        credit_limit_usd=amount,
        label=label,
        owner_email=user.email,
        order_no=src.order_no,
        rpm_limit=src.rpm_limit,
    )
    db.commit()
    return {"key_id": row.id, "key_prefix": row.key_prefix, "plaintext_key": plaintext, "credit_limit_usd": float(row.credit_limit_usd)}


@router.post("/auth/my-relay-keys/{key_id}/revoke")
def revoke_my_key(key_id: int, user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.query(RelayApiKey).filter(RelayApiKey.id == key_id, RelayApiKey.owner_email == user.email).first()
    if row is None:
        raise HTTPException(status_code=404, detail="未找到该 Key")
    accounting.revoke_key(db, row.id)
    return {"revoked": row.id}


@router.post("/auth/my-relay-keys/create", status_code=201)
def create_my_key(payload: dict[str, Any], user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    label = str(payload.get("label") or "Default API Key").strip()[:120] or "Default API Key"
    rpm_limit = max(1, min(600, int(payload.get("rpm_limit") or 60)))
    row, plaintext = accounting.issue_relay_key(
        db,
        credit_limit_usd=Decimal("0.000000"),
        label=label,
        owner_email=user.email,
        rpm_limit=rpm_limit,
    )
    db.commit()
    return {
        "key_id": row.id,
        "key_prefix": row.key_prefix,
        "label": row.label,
        "plaintext_key": plaintext,
        "credit_limit_usd": float(row.credit_limit_usd),
        "rpm_limit": row.rpm_limit,
    }


@router.get("/workspace/activity")
def workspace_activity(
    range: str = Query(default="30d"),
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    days = 1 if range == "24h" else (7 if range == "7d" else 30)
    since = utcnow() - timedelta(days=days)
    keys = db.query(RelayApiKey).filter(RelayApiKey.owner_email == user.email).order_by(RelayApiKey.id.desc()).all()
    key_map = {k.id: k for k in keys}
    key_ids = list(key_map.keys())

    logs = (
        db.query(RelayUsageLog)
        .filter(RelayUsageLog.api_key_id.in_(key_ids), RelayUsageLog.created_at >= since)
        .order_by(RelayUsageLog.id.desc())
        .limit(2000)
        .all()
        if key_ids
        else []
    )

    total_spend = Decimal("0")
    total_input = 0
    total_output = 0
    total_cache_read = 0
    by_key: dict[int, dict[str, Any]] = {}
    by_proto: dict[str, dict[str, Any]] = {}
    by_model: dict[str, dict[str, Any]] = {}
    daily: dict[str, dict[str, Any]] = defaultdict(lambda: {"requests": 0, "spend_usd": 0.0, "tokens": 0})

    for r in logs:
        cost = Decimal(r.cost_usd or 0)
        toks = int(r.input_tokens or 0) + int(r.output_tokens or 0)
        total_spend += cost
        total_input += int(r.input_tokens or 0)
        total_output += int(r.output_tokens or 0)
        total_cache_read += int(r.cache_read_tokens or 0)

        k = key_map.get(r.api_key_id)
        kb = by_key.setdefault(
            r.api_key_id,
            {"key_id": r.api_key_id, "label": (k.label if k else f"Key #{r.api_key_id}"), "key_prefix": (k.key_prefix if k else ""), "requests": 0, "spend_usd": 0.0, "tokens": 0},
        )
        kb["requests"] += 1
        kb["spend_usd"] += float(cost)
        kb["tokens"] += toks

        pb = by_proto.setdefault(r.protocol, {"protocol": r.protocol, "requests": 0, "spend_usd": 0.0, "tokens": 0})
        pb["requests"] += 1
        pb["spend_usd"] += float(cost)
        pb["tokens"] += toks

        mb = by_model.setdefault(r.model, {"model": r.model, "protocol": r.protocol, "requests": 0, "spend_usd": 0.0, "tokens": 0, "ttft_sum": 0})
        mb["requests"] += 1
        mb["spend_usd"] += float(cost)
        mb["tokens"] += toks
        mb["ttft_sum"] += int(r.ttft_ms or 0)

        day_key = r.created_at.strftime("%Y-%m-%d")
        daily[day_key]["requests"] += 1
        daily[day_key]["spend_usd"] += float(cost)
        daily[day_key]["tokens"] += toks

    token_volume = total_input + total_output
    cache_denom = total_input + total_cache_read
    cache_hit_rate = round((total_cache_read / cache_denom) * 100.0, 2) if cache_denom > 0 else None
    blended_per_1m = round((float(total_spend) / (token_volume / 1_000_000)), 4) if token_volume > 0 else None

    total_balance_usd = sum(float(max(Decimal("0"), Decimal(k.credit_limit_usd) - Decimal(k.used_usd))) for k in keys if k.status == "ACTIVE")

    usage_models = [
        {
            "model": m["model"],
            "protocol": m["protocol"],
            "requests": m["requests"],
            "tokens": m["tokens"],
            "spend_usd": round(m["spend_usd"], 6),
            "avg_ttft_ms": int(m["ttft_sum"] / max(1, m["requests"])),
        }
        for m in sorted(by_model.values(), key=lambda x: x["spend_usd"], reverse=True)
    ]

    return {
        "range": range,
        "workspace": "Default Workspace",
        "email": user.email,
        "balance_usd": round(total_balance_usd, 4),
        "active_keys_count": sum(1 for k in keys if k.status == "ACTIVE"),
        "total_spend_usd": round(float(total_spend), 6),
        "requests": len(logs),
        "token_volume": token_volume,
        "cache_hit_rate": cache_hit_rate,
        "blended_per_1m": blended_per_1m,
        "top_keys": sorted(by_key.values(), key=lambda x: x["spend_usd"], reverse=True)[:5],
        "top_protocols": sorted(by_proto.values(), key=lambda x: x["requests"], reverse=True)[:5],
        "usage_by_model": usage_models[:12],
        "daily_trend": [{"date": d, **v} for d, v in sorted(daily.items())],
    }
