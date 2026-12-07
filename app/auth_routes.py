"""Customer auth (Email + Google/GitHub OAuth2), self-service Relay Key management,
Workspace telemetry, and SSRF-hardened Customer BYOK routes for moliply.com."""

from __future__ import annotations

import base64
from collections import defaultdict
from datetime import timedelta
from decimal import Decimal
import hashlib
import hmac
import ipaddress
import json
import secrets
import socket
import time
from typing import Any
from urllib.parse import quote, urlencode, urlparse

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import settings
from app.crypto import create_jwt, decode_jwt, decrypt_text, encrypt_text, hash_password, verify_password
from app.database import get_db
from app import email_service
from app.engine import accounting, pricing
from app.engine.state_store import state_store
from app.models import (
    RelayApiKey,
    RelayGroup,
    RelaySetting,
    RelayUsageLog,
    RelayUser,
    RelayUserByokKey,
    utcnow,
)

router = APIRouter(prefix="/api/v1", tags=["auth"])

TRIAL_USD_SETTING_KEY = "new_user_trial_usd"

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

_BYOK_PRESETS: dict[str, tuple[str, str]] = {
    "anthropic": ("anthropic", "https://api.anthropic.com"),
    "openai": ("openai", "https://api.openai.com"),
    "gemini": ("gemini", "https://generativelanguage.googleapis.com"),
    "deepseek": ("openai", "https://api.deepseek.com"),
    "xai": ("openai", "https://api.x.ai/v1"),
    "openrouter": ("openai", "https://openrouter.ai/api/v1"),
    "moonshot": ("openai", "https://api.moonshot.cn/v1"),
    "dashscope": ("openai", "https://dashscope.aliyuncs.com/compatible-mode/v1"),
    "zhipu": ("openai", "https://open.bigmodel.cn/api/paas/v4"),
}


class AuthBody(BaseModel):
    email: str = Field(default="", max_length=160)
    password: str = Field(default="", max_length=128)
    email_code: str = Field(default="", max_length=16)
    turnstile_token: str = Field(default="", max_length=2048)


class SendCodeBody(BaseModel):
    email: str = Field(default="", max_length=160)
    purpose: str = Field(default="register", pattern=r"^(register|reset_password)$")
    turnstile_token: str = Field(default="", max_length=2048)


class ResetPasswordBody(BaseModel):
    email: str = Field(default="", max_length=160)
    email_code: str = Field(default="", max_length=16)
    new_password: str = Field(min_length=6, max_length=128)


class ChangePasswordBody(BaseModel):
    current_password: str = Field(default="", max_length=128)
    new_password: str = Field(min_length=6, max_length=128)


class AdminLoginBody(BaseModel):
    username: str
    password: str


class ByokCreateBody(BaseModel):
    provider: str = Field(default="openai", max_length=32)
    protocol: str = Field(default="", max_length=24)
    label: str = Field(default="", max_length=96)
    base_url: str = Field(default="", max_length=256)
    api_key: str = Field(min_length=6, max_length=512)
    models: list[str] = Field(default_factory=lambda: ["*"])
    fallback_to_pool: bool = True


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
    if user.status != "ACTIVE":
        raise HTTPException(status_code=403, detail="该账户已被风控限制访问")
    return user


def require_admin(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    tok = _bearer(authorization)
    claims = decode_jwt(tok) if tok else None
    if not claims or claims.get("role") != "admin":
        raise HTTPException(status_code=401, detail="需要管理员权限")
    return claims


def _client_ip(request: Request) -> str:
    xff = (request.headers.get("x-forwarded-for") or "").split(",", 1)[0].strip()
    if xff:
        return xff[:64]
    xri = (request.headers.get("x-real-ip") or "").strip()
    if xri:
        return xri[:64]
    return (request.client.host if request.client else "127.0.0.1")[:64]


def _check_auth_ip_rate(request: Request, action: str, *, limit_override: int | None = None) -> None:
    lim = int(limit_override if limit_override is not None else (settings.auth_ip_rpm_limit or 20))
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


def get_new_user_trial_usd(db: Session) -> Decimal:
    row = db.get(RelaySetting, TRIAL_USD_SETTING_KEY)
    if row and row.value_enc:
        try:
            val = Decimal(decrypt_text(row.value_enc).strip())
            if val >= 0:
                return val.quantize(Decimal("0.000001"))
        except Exception:  # noqa: BLE001
            pass
    return max(Decimal("0"), Decimal(str(settings.new_user_trial_usd or 0))).quantize(Decimal("0.000001"))


def set_new_user_trial_usd(db: Session, amount_usd: float) -> float:
    val = max(0.0, round(float(amount_usd), 4))
    row = db.get(RelaySetting, TRIAL_USD_SETTING_KEY)
    if row is None:
        row = RelaySetting(key=TRIAL_USD_SETTING_KEY, value_enc=encrypt_text(str(val)))
    else:
        row.value_enc = encrypt_text(str(val))
    db.add(row)
    db.commit()
    return val


@router.post("/admin/login")
def admin_login(body: AdminLoginBody, request: Request) -> dict[str, Any]:
    _check_auth_ip_rate(request, "admin_login", limit_override=min(12, max(3, int(settings.auth_ip_rpm_limit or 20))))
    if not (
        hmac.compare_digest(body.username.strip(), settings.admin_username)
        and hmac.compare_digest(body.password, settings.admin_password)
    ):
        raise HTTPException(status_code=401, detail="管理员账号或密码错误")
    token, ttl = create_jwt(settings.admin_username, role="admin", ttl_seconds=86400)
    return {"token": token, "expires_in": ttl, "username": settings.admin_username}


@router.get("/auth/providers")
def auth_providers(db: Session = Depends(get_db)) -> dict[str, Any]:
    oauth_cfg = email_service.get_effective_oauth_config(db)
    smtp_cfg = email_service.get_effective_smtp_config(db)
    return {
        "google": bool(oauth_cfg["google_client_id"] and oauth_cfg["google_client_secret"]),
        "github": bool(oauth_cfg["github_client_id"] and oauth_cfg["github_client_secret"]),
        "email_register": True,
        "email_verify_required": bool(smtp_cfg["configured"] and smtp_cfg["email_verify_required"]),
        "password_reset_enabled": bool(smtp_cfg["configured"]),
        "turnstile_enabled": bool(settings.turnstile_secret_key.strip()),
        "turnstile_site_key": settings.turnstile_site_key.strip(),
        "new_user_trial_usd": float(get_new_user_trial_usd(db)),
    }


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


@router.post("/auth/send-code")
def send_email_code(body: SendCodeBody, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    _check_auth_ip_rate(request, "send_code", limit_override=10)
    _verify_turnstile_if_enabled(body.turnstile_token, _client_ip(request))
    email = (body.email or "").strip().lower()
    if not email or "@" not in email:
        raise HTTPException(status_code=400, detail="请输入有效的邮箱地址（例如 name@gmail.com）")
    local, _, domain = email.partition("@")
    if not local or "." not in domain or domain.startswith(".") or domain.endswith("."):
        raise HTTPException(status_code=400, detail="邮箱格式不正确，请检查后重试")

    if body.purpose == "register":
        if _is_disposable_domain(domain, db=db):
            raise HTTPException(status_code=400, detail="请使用非临时邮箱地址（推荐使用 Gmail / 企业邮箱）")
        if db.query(RelayUser).filter(RelayUser.email == email).first() is not None:
            raise HTTPException(status_code=409, detail="该邮箱已注册，请直接登录或使用「找回密码」")
    else:
        user = db.query(RelayUser).filter(RelayUser.email == email).first()
        if user is None:
            raise HTTPException(status_code=404, detail="该邮箱尚未注册账户")
        if user.status != "ACTIVE":
            raise HTTPException(status_code=403, detail="该账户已被风控限制")

    try:
        return email_service.issue_and_send_otp(db, email=email, purpose=body.purpose)
    except ValueError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"验证码邮件发送失败，请检查邮箱地址或稍后重试 ({type(exc).__name__})") from exc


@router.post("/auth/register", status_code=201)
def register(body: AuthBody, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    _check_auth_ip_rate(request, "register")
    _verify_turnstile_if_enabled(body.turnstile_token, _client_ip(request))
    email, password = _validate_credentials(body.email, body.password, check_disposable=True, db=db)
    existing = db.query(RelayUser).filter(RelayUser.email == email).first()
    if existing is not None:
        if existing.status != "ACTIVE":
            raise HTTPException(status_code=403, detail="该账户已被风控限制登录，请联系管理员")
        if verify_password(password, existing.password_hash):
            existing.last_login_at = utcnow()
            db.add(existing)
            db.commit()
            token, ttl = create_jwt(existing.email, role="user")
            return {"token": token, "expires_in": ttl, "email": existing.email}
        raise HTTPException(status_code=409, detail="该邮箱已注册，请点击上方「登录」输入原密码")

    smtp_cfg = email_service.get_effective_smtp_config(db)
    if smtp_cfg["configured"] and smtp_cfg["email_verify_required"]:
        ok_otp, otp_err = email_service.verify_and_consume_otp(email=email, purpose="register", code=body.email_code)
        if not ok_otp:
            raise HTTPException(status_code=400, detail=otp_err)

    user = RelayUser(email=email, password_hash=hash_password(password), last_login_at=utcnow())
    db.add(user)
    db.flush()

    trial_usd = get_new_user_trial_usd(db)
    trial_key_plain = ""
    if trial_usd > 0:
        _, trial_key_plain = accounting.issue_relay_key(
            db,
            credit_limit_usd=trial_usd,
            label="Starter Trial Key",
            owner_email=user.email,
            order_no="TRIAL-WELCOME",
            rpm_limit=60,
        )

    db.commit()
    token, ttl = create_jwt(user.email, role="user")
    return {
        "token": token,
        "expires_in": ttl,
        "email": user.email,
        "trial_granted_usd": float(trial_usd),
        "trial_plaintext_key": trial_key_plain,
    }


@router.post("/auth/reset-password")
def reset_password_by_code(body: ResetPasswordBody, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    _check_auth_ip_rate(request, "reset_pw", limit_override=10)
    email, new_pw = _validate_credentials(body.email, body.new_password, check_disposable=False, db=db)
    user = db.query(RelayUser).filter(RelayUser.email == email).first()
    if user is None:
        raise HTTPException(status_code=404, detail="该邮箱尚未注册账户")
    if user.status != "ACTIVE":
        raise HTTPException(status_code=403, detail="该账户已被风控限制登录")

    ok_otp, otp_err = email_service.verify_and_consume_otp(email=email, purpose="reset_password", code=body.email_code)
    if not ok_otp:
        raise HTTPException(status_code=400, detail=otp_err)

    user.password_hash = hash_password(new_pw)
    user.last_login_at = utcnow()
    db.add(user)
    db.commit()
    token, ttl = create_jwt(user.email, role="user")
    return {"ok": True, "token": token, "expires_in": ttl, "email": user.email}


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


@router.post("/auth/change-password")
def change_password(
    body: ChangePasswordBody,
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not user.oauth_provider and not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="当前密码不正确")
    if len(body.new_password) < 6:
        raise HTTPException(status_code=400, detail="新密码长度至少需要 6 位字符")
    user.password_hash = hash_password(body.new_password)
    user.oauth_provider = ""
    db.add(user)
    db.commit()
    return {"ok": True}


@router.get("/auth/me")
def me(user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    grp = db.get(RelayGroup, user.group_slug or "default")
    return {
        "id": user.id,
        "email": user.email,
        "group_slug": user.group_slug or "default",
        "group_name": grp.name if grp else (user.group_slug or "default"),
        "rpm_limit": user.rpm_limit,
        "tpm_limit": user.tpm_limit,
        "oauth_provider": user.oauth_provider,
        "created_at": user.created_at.isoformat() + "Z",
    }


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
def oauth_start(provider: str, next: str = Query(default="/"), db: Session = Depends(get_db)) -> RedirectResponse:
    p = provider.strip().lower()
    base = settings.public_base_url.rstrip("/")
    redir = f"{base}/api/v1/auth/oauth/{p}/callback"
    st = _sign_state(p, next)
    oauth_cfg = email_service.get_effective_oauth_config(db)
    if p == "google" and oauth_cfg["google_client_id"] and oauth_cfg["google_client_secret"]:
        qs = urlencode({"client_id": oauth_cfg["google_client_id"], "redirect_uri": redir, "response_type": "code", "scope": "openid email profile", "state": st, "prompt": "select_account"})
        return RedirectResponse(f"https://accounts.google.com/o/oauth2/v2/auth?{qs}", status_code=302)
    if p == "github" and oauth_cfg["github_client_id"] and oauth_cfg["github_client_secret"]:
        qs = urlencode({"client_id": oauth_cfg["github_client_id"], "redirect_uri": redir, "scope": "read:user user:email", "state": st})
        return RedirectResponse(f"https://github.com/login/oauth/authorize?{qs}", status_code=302)
    raise HTTPException(status_code=503, detail=f"{p} OAuth 未配置")


@router.get("/auth/oauth/{provider}/callback")
def oauth_callback(provider: str, code: str = "", state: str = "", db: Session = Depends(get_db)) -> RedirectResponse:
    p = provider.strip().lower()
    base = settings.public_base_url.rstrip("/")
    redir = f"{base}/api/v1/auth/oauth/{p}/callback"
    oauth_cfg = email_service.get_effective_oauth_config(db)
    try:
        next_path = _verify_state(state, p)
        with httpx.Client(timeout=12.0) as client:
            if p == "google":
                tok = client.post("https://oauth2.googleapis.com/token", data={"client_id": oauth_cfg["google_client_id"], "client_secret": oauth_cfg["google_client_secret"], "code": code, "grant_type": "authorization_code", "redirect_uri": redir}).json().get("access_token")
                info = client.get("https://openidconnect.googleapis.com/v1/userinfo", headers={"Authorization": f"Bearer {tok}"}).json()
                if not info.get("email") or not info.get("email_verified"):
                    raise ValueError("Google 邮箱未验证")
                email = str(info["email"]).strip().lower()
            else:
                tok = client.post("https://github.com/login/oauth/access_token", headers={"Accept": "application/json"}, data={"client_id": oauth_cfg["github_client_id"], "client_secret": oauth_cfg["github_client_secret"], "code": code, "redirect_uri": redir}).json().get("access_token")
                emails = client.get("https://api.github.com/user/emails", headers={"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json"}).json()
                verified = [e for e in (emails if isinstance(emails, list) else []) if e.get("verified") and e.get("email")]
                primary = [e for e in verified if e.get("primary")]
                if not (primary or verified):
                    raise ValueError("GitHub 邮箱未验证")
                email = str((primary or verified)[0]["email"]).strip().lower()

        user = db.query(RelayUser).filter(RelayUser.email == email).first()
        if user is None:
            user = RelayUser(email=email, password_hash=hash_password(secrets.token_urlsafe(24)), oauth_provider=p, last_login_at=utcnow())
            db.add(user)
            db.flush()
            trial_usd = get_new_user_trial_usd(db)
            if trial_usd > 0:
                accounting.issue_relay_key(db, credit_limit_usd=trial_usd, label="Starter Trial Key", owner_email=email, order_no="TRIAL-OAUTH")
        else:
            if user.status != "ACTIVE":
                raise ValueError("账户已被风控限制登录")
            user.last_login_at = utcnow()
            db.add(user)
        db.commit()
        jwt_tok, _ = create_jwt(user.email, role="user")
        return RedirectResponse(f"{base}{next_path}#oauth_token={quote(jwt_tok)}&oauth_email={quote(user.email)}", status_code=302)
    except Exception as exc:  # noqa: BLE001
        return RedirectResponse(f"{base}/#oauth_error={quote(str(exc)[:120])}", status_code=302)


def _serialize_user_key(k: RelayApiKey) -> dict[str, Any]:
    rem = max(Decimal("0"), Decimal(k.credit_limit_usd) - Decimal(k.used_usd))
    return {
        "id": k.id,
        "key_prefix": k.key_prefix,
        "label": k.label,
        "order_no": k.order_no,
        "group_slug": k.group_slug or "",
        "credit_limit_usd": float(k.credit_limit_usd),
        "used_usd": float(k.used_usd),
        "reserved_usd": float(k.reserved_usd),
        "remaining_usd": float(rem),
        "rpm_limit": k.rpm_limit,
        "tpm_limit": k.tpm_limit,
        "allowed_protocols": k.allowed_protocols or ["anthropic", "openai", "gemini"],
        "allowed_models": k.allowed_models or ["*"],
        "fallback_models": list(k.fallback_models_json or []),
        "status": k.status,
        "expires_at": (k.expires_at.isoformat() + "Z") if k.expires_at else None,
        "last_used_at": (k.last_used_at.isoformat() + "Z") if k.last_used_at else None,
        "created_at": k.created_at.isoformat() + "Z",
    }


@router.get("/auth/my-relay-keys")
def my_relay_keys(
    log_limit: int = Query(default=60, ge=1, le=500),
    model: str = Query(default=""),
    key_id: int = Query(default=0),
    status_filter: str = Query(default=""),
    user: RelayUser = Depends(require_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    keys = db.query(RelayApiKey).filter(RelayApiKey.owner_email == user.email).order_by(RelayApiKey.id.desc()).all()
    key_map = {k.id: k for k in keys}
    key_ids = [k.id for k in keys]

    logs: list[RelayUsageLog] = []
    if key_ids:
        q = db.query(RelayUsageLog).filter(RelayUsageLog.api_key_id.in_(key_ids))
        if key_id and key_id in key_map:
            q = q.filter(RelayUsageLog.api_key_id == key_id)
        if model.strip():
            q = q.filter(RelayUsageLog.model.ilike(f"%{model.strip()}%"))
        if status_filter == "ok":
            q = q.filter(RelayUsageLog.status_code < 400)
        elif status_filter == "error":
            q = q.filter(RelayUsageLog.status_code >= 400)
        logs = q.order_by(RelayUsageLog.id.desc()).limit(log_limit).all()

    return {
        "api_base": settings.public_base_url.rstrip("/"),
        "keys": [_serialize_user_key(k) for k in keys],
        "recent_logs": [
            {
                "id": r.id,
                "request_id": r.request_id,
                "api_key_id": r.api_key_id,
                "key_prefix": key_map[r.api_key_id].key_prefix if r.api_key_id in key_map else "",
                "key_label": key_map[r.api_key_id].label if r.api_key_id in key_map else "",
                "model": r.model,
                "protocol": r.protocol,
                "is_stream": r.is_stream,
                "input_tokens": r.input_tokens,
                "output_tokens": r.output_tokens,
                "cache_creation_tokens": r.cache_creation_tokens,
                "cache_read_tokens": r.cache_read_tokens,
                "cost_usd": float(r.cost_usd),
                "ttft_ms": r.ttft_ms,
                "total_ms": r.total_ms,
                "billing_source": r.billing_source or "upstream_exact",
                "status_code": r.status_code,
                "created_at": r.created_at.isoformat() + "Z",
            }
            for r in logs
        ],
    }


@router.post("/auth/my-relay-keys/create", status_code=201)
def create_my_key(payload: dict[str, Any], user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    label = str(payload.get("label") or "Default API Key").strip()[:120] or "Default API Key"
    rpm_limit = max(1, min(1200, int(payload.get("rpm_limit") or 60)))
    tpm_limit = max(1000, min(10_000_000, int(payload.get("tpm_limit") or 150_000)))
    valid_days_raw = payload.get("valid_days")
    valid_days = max(1, min(3650, int(valid_days_raw))) if valid_days_raw else None

    allowed_protocols = payload.get("allowed_protocols")
    if isinstance(allowed_protocols, list) and allowed_protocols:
        allowed_protocols = [str(p).strip().lower() for p in allowed_protocols if str(p).strip().lower() in {"anthropic", "openai", "gemini"}]
    else:
        allowed_protocols = ["anthropic", "openai", "gemini"]

    allowed_models = payload.get("allowed_models")
    if isinstance(allowed_models, list) and allowed_models:
        allowed_models = [str(m).strip() for m in allowed_models if str(m).strip()][:50]
    else:
        allowed_models = ["*"]

    initial_credit = Decimal("0.000000")
    alloc_from_id = int(payload.get("allocate_from_key_id") or 0)
    alloc_usd = Decimal(str(payload.get("allocate_usd") or "0")).quantize(Decimal("0.000001"))

    if alloc_from_id > 0 and alloc_usd > 0:
        src = (
            db.query(RelayApiKey)
            .filter(RelayApiKey.id == alloc_from_id, RelayApiKey.owner_email == user.email, RelayApiKey.status == "ACTIVE")
            .first()
        )
        if src is None:
            raise HTTPException(status_code=404, detail="未找到用于划转额度的来源密钥")
        avail = Decimal(src.credit_limit_usd) - Decimal(src.used_usd) - Decimal(src.reserved_usd)
        if avail < alloc_usd:
            raise HTTPException(status_code=400, detail=f"来源密钥可用余额不足（当前可划转 ${avail:.2f}）")
        src.credit_limit_usd = Decimal(src.credit_limit_usd) - alloc_usd
        if Decimal(src.used_usd) >= Decimal(src.credit_limit_usd):
            src.status = "EXHAUSTED"
        db.add(src)
        initial_credit = alloc_usd

    row, plaintext = accounting.issue_relay_key(
        db,
        credit_limit_usd=initial_credit,
        label=label,
        owner_email=user.email,
        rpm_limit=rpm_limit,
        tpm_limit=tpm_limit,
        valid_days=valid_days,
        allowed_protocols=allowed_protocols,
        allowed_models=allowed_models,
    )
    db.commit()
    return {
        "key_id": row.id,
        "key_prefix": row.key_prefix,
        "label": row.label,
        "plaintext_key": plaintext,
        "credit_limit_usd": float(row.credit_limit_usd),
        "rpm_limit": row.rpm_limit,
        "tpm_limit": row.tpm_limit,
    }


@router.post("/auth/my-relay-keys/split", status_code=201)
def split_my_key(payload: dict[str, Any], user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    src_id = int(payload.get("source_key_id") or 0)
    amount = Decimal(str(payload.get("amount_usd") or "0")).quantize(Decimal("0.000001"))
    label = str(payload.get("label") or "子项目 Key").strip()[:120]
    rpm_limit = max(1, min(1200, int(payload.get("rpm_limit") or 0)))
    allowed_models = payload.get("allowed_models")
    models_list = [str(x).strip() for x in allowed_models if str(x).strip()] if isinstance(allowed_models, list) and allowed_models else None

    if amount < Decimal("0.50"):
        raise HTTPException(status_code=400, detail="子 Key 分配额度最低 $0.50")
    src = db.query(RelayApiKey).filter(RelayApiKey.id == src_id, RelayApiKey.owner_email == user.email, RelayApiKey.status == "ACTIVE").first()
    if src is None:
        raise HTTPException(status_code=404, detail="未找到可用的来源 Key")
    avail = Decimal(src.credit_limit_usd) - Decimal(src.used_usd) - Decimal(src.reserved_usd)
    if avail < amount:
        raise HTTPException(status_code=400, detail=f"来源 Key 余额不足（当前剩余 ${avail:.2f}）")
    src.credit_limit_usd = Decimal(src.credit_limit_usd) - amount
    if Decimal(src.used_usd) >= Decimal(src.credit_limit_usd):
        src.status = "EXHAUSTED"
    db.add(src)
    row, plaintext = accounting.issue_relay_key(
        db,
        credit_limit_usd=amount,
        label=label,
        owner_email=user.email,
        order_no=src.order_no,
        rpm_limit=rpm_limit if rpm_limit > 0 else src.rpm_limit,
        tpm_limit=src.tpm_limit,
        allowed_models=models_list or src.allowed_models,
    )
    db.commit()
    return {"key_id": row.id, "key_prefix": row.key_prefix, "plaintext_key": plaintext, "credit_limit_usd": float(row.credit_limit_usd)}


@router.post("/auth/my-relay-keys/transfer")
def transfer_between_keys(payload: dict[str, Any], user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    src_id = int(payload.get("source_key_id") or 0)
    dst_id = int(payload.get("target_key_id") or 0)
    amount = Decimal(str(payload.get("amount_usd") or "0")).quantize(Decimal("0.000001"))
    if src_id == dst_id or src_id <= 0 or dst_id <= 0:
        raise HTTPException(status_code=400, detail="请选择两个不同的密钥进行额度划转")
    if amount <= Decimal("0"):
        raise HTTPException(status_code=400, detail="划转金额必须大于 $0")

    src = db.query(RelayApiKey).filter(RelayApiKey.id == src_id, RelayApiKey.owner_email == user.email, RelayApiKey.status == "ACTIVE").first()
    dst = db.query(RelayApiKey).filter(RelayApiKey.id == dst_id, RelayApiKey.owner_email == user.email, RelayApiKey.status.in_(["ACTIVE", "EXHAUSTED"])).first()
    if src is None or dst is None:
        raise HTTPException(status_code=404, detail="来源或目标密钥不存在或不可用")

    avail = Decimal(src.credit_limit_usd) - Decimal(src.used_usd) - Decimal(src.reserved_usd)
    if avail < amount:
        raise HTTPException(status_code=400, detail=f"来源密钥可划转余额不足（当前可划转 ${avail:.2f}）")

    src.credit_limit_usd = Decimal(src.credit_limit_usd) - amount
    if Decimal(src.used_usd) >= Decimal(src.credit_limit_usd):
        src.status = "EXHAUSTED"
    dst.credit_limit_usd = Decimal(dst.credit_limit_usd) + amount
    if dst.status == "EXHAUSTED" and Decimal(dst.used_usd) < Decimal(dst.credit_limit_usd):
        dst.status = "ACTIVE"
    db.add_all([src, dst])
    db.commit()
    return {
        "ok": True,
        "transferred_usd": float(amount),
        "source": _serialize_user_key(src),
        "target": _serialize_user_key(dst),
    }


@router.patch("/auth/my-relay-keys/{key_id}")
def update_my_key(key_id: int, payload: dict[str, Any], user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.query(RelayApiKey).filter(RelayApiKey.id == key_id, RelayApiKey.owner_email == user.email).first()
    if row is None:
        raise HTTPException(status_code=404, detail="未找到该密钥")
    if "label" in payload:
        row.label = str(payload["label"] or "").strip()[:120] or row.label
    if "rpm_limit" in payload and payload["rpm_limit"] is not None:
        row.rpm_limit = max(1, min(1200, int(payload["rpm_limit"])))
    if "tpm_limit" in payload and payload["tpm_limit"] is not None:
        row.tpm_limit = max(1000, min(10_000_000, int(payload["tpm_limit"])))
    if "allowed_protocols" in payload and isinstance(payload["allowed_protocols"], list):
        protos = [str(p).strip().lower() for p in payload["allowed_protocols"] if str(p).strip().lower() in {"anthropic", "openai", "gemini"}]
        if protos:
            row.allowed_protocols = protos
    if "allowed_models" in payload and isinstance(payload["allowed_models"], list):
        mods = [str(m).strip() for m in payload["allowed_models"] if str(m).strip()][:50]
        row.allowed_models = mods or ["*"]
    if "fallback_models" in payload and isinstance(payload["fallback_models"], list):
        fbs = [str(m).strip() for m in payload["fallback_models"] if str(m).strip()][:10]
        row.fallback_models_json = fbs
    db.add(row)
    db.commit()
    return {"key": _serialize_user_key(row)}


@router.post("/auth/my-relay-keys/{key_id}/rotate")
def rotate_my_key(key_id: int, user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    res = accounting.rotate_relay_key(db, key_id, owner_email=user.email)
    if res is None:
        raise HTTPException(status_code=400, detail="该密钥已吊销或冻结，无法重置")
    row, plaintext = res
    return {"key": _serialize_user_key(row), "plaintext_key": plaintext}


@router.post("/auth/my-relay-keys/{key_id}/revoke")
def revoke_my_key(key_id: int, user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.query(RelayApiKey).filter(RelayApiKey.id == key_id, RelayApiKey.owner_email == user.email).first()
    if row is None:
        raise HTTPException(status_code=404, detail="未找到该 Key")

    reclaimed = Decimal("0")
    reclaimed_to_prefix = ""
    if row.status in {"ACTIVE", "EXHAUSTED"}:
        avail = max(Decimal("0"), Decimal(row.credit_limit_usd) - Decimal(row.used_usd) - Decimal(row.reserved_usd))
        if avail > Decimal("0"):
            sibling = (
                db.query(RelayApiKey)
                .filter(
                    RelayApiKey.owner_email == user.email,
                    RelayApiKey.id != row.id,
                    RelayApiKey.status.in_(["ACTIVE", "EXHAUSTED"]),
                )
                .order_by(RelayApiKey.id.asc())
                .first()
            )
            if sibling is not None:
                row.credit_limit_usd = Decimal(row.credit_limit_usd) - avail
                sibling.credit_limit_usd = Decimal(sibling.credit_limit_usd) + avail
                if sibling.status == "EXHAUSTED" and Decimal(sibling.used_usd) < Decimal(sibling.credit_limit_usd):
                    sibling.status = "ACTIVE"
                db.add_all([row, sibling])
                db.flush()
                reclaimed = avail
                reclaimed_to_prefix = sibling.key_prefix

    accounting.revoke_key(db, row.id)
    return {
        "revoked": row.id,
        "reclaimed_usd": float(reclaimed),
        "reclaimed_to_prefix": reclaimed_to_prefix,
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
        .limit(5000)
        .all()
        if key_ids
        else []
    )

    total_spend = Decimal("0")
    total_input = 0
    total_output = 0
    total_cache_read = 0
    total_cache_write = 0
    estimated_saved = Decimal("0")
    ok_count = 0
    ttft_sum = 0
    ttft_cnt = 0
    by_key: dict[int, dict[str, Any]] = {}
    by_proto: dict[str, dict[str, Any]] = {}
    by_model: dict[str, dict[str, Any]] = {}
    daily: dict[str, dict[str, Any]] = defaultdict(lambda: {"requests": 0, "spend_usd": 0.0, "tokens": 0, "cache_tokens": 0})

    for r in logs:
        cost = Decimal(r.cost_usd or 0)
        in_t = int(r.input_tokens or 0)
        out_t = int(r.output_tokens or 0)
        cr_t = int(r.cache_read_tokens or 0)
        cw_t = int(r.cache_creation_tokens or 0)
        toks = in_t + out_t + cr_t
        total_spend += cost
        total_input += in_t
        total_output += out_t
        total_cache_read += cr_t
        total_cache_write += cw_t

        if cr_t > 0:
            spec = pricing.resolve_price(r.model, db=db)
            diff_rate = max(Decimal("0"), spec.input_per_1m - spec.cache_read_per_1m)
            estimated_saved += (Decimal(cr_t) * diff_rate) / Decimal("1000000")

        if int(r.status_code or 200) < 400:
            ok_count += 1
        if r.ttft_ms and int(r.ttft_ms) > 0:
            ttft_sum += int(r.ttft_ms)
            ttft_cnt += 1

        k = key_map.get(r.api_key_id)
        kb = by_key.setdefault(
            r.api_key_id,
            {
                "key_id": r.api_key_id,
                "label": (k.label if k else f"Key #{r.api_key_id}"),
                "key_prefix": (k.key_prefix if k else ""),
                "requests": 0,
                "spend_usd": 0.0,
                "tokens": 0,
            },
        )
        kb["requests"] += 1
        kb["spend_usd"] += float(cost)
        kb["tokens"] += toks

        pb = by_proto.setdefault(r.protocol, {"protocol": r.protocol, "requests": 0, "spend_usd": 0.0, "tokens": 0})
        pb["requests"] += 1
        pb["spend_usd"] += float(cost)
        pb["tokens"] += toks

        mb = by_model.setdefault(
            r.model,
            {"model": r.model, "protocol": r.protocol, "requests": 0, "spend_usd": 0.0, "tokens": 0, "cache_read_tokens": 0, "ttft_sum": 0},
        )
        mb["requests"] += 1
        mb["spend_usd"] += float(cost)
        mb["tokens"] += toks
        mb["cache_read_tokens"] += cr_t
        mb["ttft_sum"] += int(r.ttft_ms or 0)

        day_key = r.created_at.strftime("%Y-%m-%d")
        daily[day_key]["requests"] += 1
        daily[day_key]["spend_usd"] = round(daily[day_key]["spend_usd"] + float(cost), 6)
        daily[day_key]["tokens"] += toks
        daily[day_key]["cache_tokens"] += cr_t

    token_volume = total_input + total_output + total_cache_read
    cache_denom = total_input + total_cache_read
    cache_hit_rate = round((total_cache_read / cache_denom) * 100.0, 2) if cache_denom > 0 else None
    blended_per_1m = round((float(total_spend) / (token_volume / 1_000_000)), 4) if token_volume > 0 else None

    total_balance_usd = sum(
        float(max(Decimal("0"), Decimal(k.credit_limit_usd) - Decimal(k.used_usd)))
        for k in keys
        if k.status in {"ACTIVE", "EXHAUSTED"}
    )

    grp_slug = (user.group_slug or "default").strip().lower() or "default"
    grp = db.get(RelayGroup, grp_slug) or db.get(RelayGroup, "default")
    byok_cnt = db.query(RelayUserByokKey).filter(RelayUserByokKey.user_email == user.email, RelayUserByokKey.enabled.is_(True)).count()

    usage_models = [
        {
            "model": m["model"],
            "protocol": m["protocol"],
            "requests": m["requests"],
            "tokens": m["tokens"],
            "cache_read_tokens": m["cache_read_tokens"],
            "spend_usd": round(m["spend_usd"], 6),
            "avg_ttft_ms": int(m["ttft_sum"] / max(1, m["requests"])),
        }
        for m in sorted(by_model.values(), key=lambda x: x["spend_usd"], reverse=True)
    ]

    return {
        "range": range,
        "workspace": "Default Workspace",
        "email": user.email,
        "api_base": settings.public_base_url.rstrip("/"),
        "group_slug": grp.slug if grp else grp_slug,
        "group_name": grp.name if grp else grp_slug,
        "group_multiplier": float(grp.price_multiplier) if grp else 1.0,
        "group_rpm_limit": int(grp.rpm_limit) if grp else 600,
        "group_tpm_limit": int(grp.tpm_limit) if grp else 1_000_000,
        "group_max_concurrency": int(grp.max_concurrency) if grp else 100,
        "fallback_group": grp.fallback_group if grp else None,
        "user_rpm_limit": user.rpm_limit,
        "user_tpm_limit": user.tpm_limit,
        "balance_usd": round(total_balance_usd, 4),
        "active_keys_count": sum(1 for k in keys if k.status == "ACTIVE"),
        "total_keys_count": len(keys),
        "byok_keys_count": byok_cnt,
        "total_spend_usd": round(float(total_spend), 6),
        "estimated_cache_saved_usd": round(float(estimated_saved), 4),
        "requests": len(logs),
        "success_rate_pct": round((ok_count / len(logs)) * 100.0, 2) if logs else None,
        "avg_ttft_ms": int(ttft_sum / ttft_cnt) if ttft_cnt > 0 else None,
        "token_volume": token_volume,
        "input_tokens": total_input,
        "output_tokens": total_output,
        "cache_read_tokens": total_cache_read,
        "cache_write_tokens": total_cache_write,
        "cache_hit_rate": cache_hit_rate,
        "blended_per_1m": blended_per_1m,
        "top_keys": sorted(by_key.values(), key=lambda x: (x["spend_usd"], x["requests"]), reverse=True)[:5],
        "top_protocols": sorted(by_proto.values(), key=lambda x: x["requests"], reverse=True)[:5],
        "usage_by_model": usage_models[:15],
        "daily_trend": [{"date": d, **v} for d, v in sorted(daily.items())],
    }


# --- SSRF-Hardened Customer BYOK (Bring Your Own Key) ------------------------

_TRUSTED_BYOK_HOSTS = frozenset(
    {
        "api.anthropic.com",
        "api.openai.com",
        "generativelanguage.googleapis.com",
        "api.deepseek.com",
        "api.x.ai",
        "openrouter.ai",
        "api.moonshot.cn",
        "dashscope.aliyuncs.com",
        "open.bigmodel.cn",
    }
)


def _validate_public_https_url(raw_url: str) -> str:
    """Ensure customer-supplied BYOK base_url is HTTPS and never resolves to private/internal IPs."""
    cleaned = raw_url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise HTTPException(status_code=400, detail="BYOK 上游地址必须使用 https:// 协议")

    host = parsed.hostname.strip().lower()
    if host in {"localhost", "host.docker.internal"} or host.endswith((".local", ".internal", ".localhost", ".lan")):
        raise HTTPException(status_code=400, detail="禁止配置内网或本地回环地址")

    # Check literal IP first
    try:
        ip_obj = ipaddress.ip_address(host)
        if not ip_obj.is_global:
            raise HTTPException(status_code=400, detail="禁止配置私有或保留网段 IP")
        return cleaned
    except ValueError:
        pass

    if host in _TRUSTED_BYOK_HOSTS:
        return cleaned

    # Resolve DNS for custom domains and block loopback/private/link-local/metadata records
    try:
        infos = socket.getaddrinfo(host, parsed.port or 443, proto=socket.IPPROTO_TCP)
        for info in infos:
            ip_str = info[4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            if not ip_obj.is_global:
                raise HTTPException(status_code=400, detail="目标域名解析包含非公网地址，已拦截")
    except HTTPException:
        raise
    except socket.gaierror:
        pass
    return cleaned


def _mask_secret(secret: str) -> str:
    s = secret.strip()
    if len(s) <= 10:
        return s[:3] + "…" + s[-2:]
    return f"{s[:7]}…{s[-4:]}"


def _ser_byok(r: RelayUserByokKey) -> dict[str, Any]:
    return {
        "id": r.id,
        "provider": r.provider,
        "protocol": r.protocol,
        "label": r.label,
        "base_url": r.base_url,
        "key_hint": r.key_hint,
        "models": r.models_json or ["*"],
        "enabled": r.enabled,
        "fallback_to_pool": r.fallback_to_pool,
        "last_status": r.last_status,
        "last_used_at": (r.last_used_at.isoformat() + "Z") if r.last_used_at else None,
        "created_at": r.created_at.isoformat() + "Z",
    }


@router.get("/workspace/byok")
def list_my_byok(user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.query(RelayUserByokKey).filter(RelayUserByokKey.user_email == user.email).order_by(RelayUserByokKey.id.desc()).all()
    return {
        "presets": [
            {"id": k, "protocol": proto, "base_url": url}
            for k, (proto, url) in _BYOK_PRESETS.items()
        ],
        "keys": [_ser_byok(r) for r in rows],
    }


@router.post("/workspace/byok", status_code=201)
def create_my_byok(body: ByokCreateBody, user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    prov = body.provider.strip().lower() or "openai"
    preset_proto, preset_url = _BYOK_PRESETS.get(prov, ("openai", "https://api.openai.com"))
    proto = (body.protocol.strip().lower() or preset_proto)
    if proto not in {"anthropic", "openai", "gemini"}:
        raise HTTPException(status_code=400, detail="协议必须为 anthropic / openai / gemini")

    raw_url = body.base_url.strip() or preset_url
    safe_url = _validate_public_https_url(raw_url)
    secret = body.api_key.strip()
    models = [str(m).strip() for m in (body.models or ["*"]) if str(m).strip()][:50] or ["*"]

    cnt = db.query(RelayUserByokKey).filter(RelayUserByokKey.user_email == user.email).count()
    if cnt >= 20:
        raise HTTPException(status_code=400, detail="单账户最多保存 20 把自有上游密钥")

    row = RelayUserByokKey(
        user_email=user.email,
        provider=prov,
        protocol=proto,
        label=body.label.strip()[:96] or f"{prov.upper()} BYOK",
        base_url=safe_url,
        api_key_enc=encrypt_text(secret),
        key_hint=_mask_secret(secret),
        models_json=models,
        enabled=True,
        fallback_to_pool=body.fallback_to_pool,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"byok": _ser_byok(row)}


@router.patch("/workspace/byok/{byok_id}")
def update_my_byok(byok_id: int, payload: dict[str, Any], user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.query(RelayUserByokKey).filter(RelayUserByokKey.id == byok_id, RelayUserByokKey.user_email == user.email).first()
    if row is None:
        raise HTTPException(status_code=404, detail="未找到该 BYOK 密钥")
    if "enabled" in payload:
        row.enabled = bool(payload["enabled"])
    if "fallback_to_pool" in payload:
        row.fallback_to_pool = bool(payload["fallback_to_pool"])
    if "label" in payload:
        row.label = str(payload["label"] or "").strip()[:96] or row.label
    if "models" in payload and isinstance(payload["models"], list):
        row.models_json = [str(m).strip() for m in payload["models"] if str(m).strip()][:50] or ["*"]
    db.add(row)
    db.commit()
    return {"byok": _ser_byok(row)}


@router.post("/workspace/byok/{byok_id}/test")
async def test_my_byok(byok_id: int, user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.query(RelayUserByokKey).filter(RelayUserByokKey.id == byok_id, RelayUserByokKey.user_email == user.email).first()
    if row is None:
        raise HTTPException(status_code=404, detail="未找到该 BYOK 密钥")
    safe_url = _validate_public_https_url(row.base_url)
    secret = decrypt_text(row.api_key_enc).strip()
    probe = "/v1beta/models" if row.protocol == "gemini" else "/v1/models"
    if safe_url.endswith("/v1") and probe.startswith("/v1/"):
        url = safe_url + probe[3:]
    elif safe_url.endswith("/v1beta") and probe.startswith("/v1beta/"):
        url = safe_url + probe[7:]
    else:
        url = safe_url + probe

    headers = {"Accept": "application/json"}
    if row.protocol == "anthropic":
        headers["x-api-key"] = secret
        headers["anthropic-version"] = "2023-06-01"
    elif row.protocol == "gemini":
        headers["x-goog-api-key"] = secret
    else:
        headers["Authorization"] = f"Bearer {secret}"

    t0 = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            resp = await client.get(url, headers=headers)
        ms = int((time.monotonic() - t0) * 1000)
        ok = resp.status_code < 400
        row.last_status = f"HTTP {resp.status_code} ({ms}ms)"
        db.add(row)
        db.commit()
        return {"ok": ok, "status_code": resp.status_code, "latency_ms": ms}
    except Exception as exc:  # noqa: BLE001
        row.last_status = f"Error: {type(exc).__name__}"
        db.add(row)
        db.commit()
        return {"ok": False, "latency_ms": int((time.monotonic() - t0) * 1000), "detail": str(exc)[:140]}


@router.delete("/workspace/byok/{byok_id}")
def delete_my_byok(byok_id: int, user: RelayUser = Depends(require_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.query(RelayUserByokKey).filter(RelayUserByokKey.id == byok_id, RelayUserByokKey.user_email == user.email).first()
    if row is None:
        raise HTTPException(status_code=404, detail="未找到该 BYOK 密钥")
    db.delete(row)
    db.commit()
    return {"deleted": byok_id}
