"""Customer auth (Email + Google/GitHub OAuth2) & self-service Relay Key routes for moliply.com."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from decimal import Decimal
from typing import Any
from urllib.parse import quote, urlencode

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import settings
from app.crypto import create_jwt, decode_jwt, hash_password, verify_password
from app.database import get_db
from app.engine import accounting
from app.models import RelayApiKey, RelayUsageLog, RelayUser, utcnow

router = APIRouter(prefix="/api/v1", tags=["auth"])

_DISPOSABLE = {"mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com", "yopmail.com", "trashmail.com"}


class AuthBody(BaseModel):
    email: str = Field(min_length=4, max_length=160)
    password: str = Field(min_length=8, max_length=128)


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
def auth_providers() -> dict[str, bool]:
    return {
        "google": bool(settings.google_oauth_client_id and settings.google_oauth_client_secret),
        "github": bool(settings.github_oauth_client_id and settings.github_oauth_client_secret),
        "email_register": True,
    }


@router.post("/auth/register", status_code=201)
def register(body: AuthBody, db: Session = Depends(get_db)) -> dict[str, Any]:
    email = body.email.strip().lower()
    if "@" not in email or email.rsplit("@", 1)[-1] in _DISPOSABLE:
        raise HTTPException(status_code=400, detail="请使用有效的非临时邮箱注册")
    if db.query(RelayUser).filter(RelayUser.email == email).first():
        raise HTTPException(status_code=409, detail="该邮箱已注册，请直接登录")
    user = RelayUser(email=email, password_hash=hash_password(body.password), last_login_at=utcnow())
    db.add(user)
    db.commit()
    token, ttl = create_jwt(user.email, role="user")
    return {"token": token, "expires_in": ttl, "email": user.email}


@router.post("/auth/login")
def login(body: AuthBody, db: Session = Depends(get_db)) -> dict[str, Any]:
    email = body.email.strip().lower()
    user = db.query(RelayUser).filter(RelayUser.email == email).first()
    if user is None or not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="邮箱或密码错误")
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
