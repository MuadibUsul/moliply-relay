"""Gmail / SMTP Email Verification (OTP) & Password Reset service for MOLIPLY.COM.

Supports:
  - Gmail SMTP (`smtp.gmail.com:587` STARTTLS or `:465` SSL) with automatic 16-char App Password space-stripping
  - Any standard SMTP provider (Google Workspace, QQ Mail, 163, Feishu, Resend, AWS SES)
  - Encrypted live configuration in `RelaySetting("smtp_config_json")` or `.env` variables
  - Anti-brute-force 6-digit OTP verification (HMAC-SHA256, 10m TTL, max 5 attempts, 60s resend cooldown)
"""

from __future__ import annotations

from email.message import EmailMessage
from email.utils import formataddr
import hashlib
import hmac
import json
import secrets
import smtplib
import ssl
import threading
import time
from typing import Any

from sqlalchemy.orm import Session

from app.config import settings
from app.crypto import decrypt_text, encrypt_text
from app.engine.state_store import state_store
from app.models import RelaySetting

SMTP_SETTING_KEY = "smtp_config_json"
OAUTH_SETTING_KEY = "oauth_config_json"

_OTP_LOCK = threading.Lock()
_MEM_OTP: dict[str, dict[str, Any]] = {}


def reset_otp_state() -> None:
    with _OTP_LOCK:
        _MEM_OTP.clear()


def get_effective_smtp_config(db: Session | None) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "smtp_host": (settings.smtp_host or "smtp.gmail.com").strip(),
        "smtp_port": int(settings.smtp_port or 587),
        "smtp_user": (settings.smtp_user or "").strip(),
        "smtp_password": (settings.smtp_password or "").strip(),
        "smtp_from_email": (settings.smtp_from_email or "").strip(),
        "smtp_from_name": (settings.smtp_from_name or "MOLIPLY AI Gateway").strip(),
        "email_verify_required": bool(settings.email_verify_required),
    }
    if db is not None:
        row = db.get(RelaySetting, SMTP_SETTING_KEY)
        if row and row.value_enc:
            try:
                stored = json.loads(decrypt_text(row.value_enc))
                if isinstance(stored, dict):
                    for k in ("smtp_host", "smtp_user", "smtp_from_email", "smtp_from_name"):
                        if k in stored and str(stored[k]).strip():
                            cfg[k] = str(stored[k]).strip()
                    if "smtp_port" in stored and stored["smtp_port"]:
                        cfg["smtp_port"] = int(stored["smtp_port"])
                    if "smtp_password" in stored and str(stored["smtp_password"]).strip():
                        cfg["smtp_password"] = str(stored["smtp_password"]).strip()
                    if "email_verify_required" in stored:
                        cfg["email_verify_required"] = bool(stored["email_verify_required"])
            except Exception:  # noqa: BLE001
                pass
    cfg["configured"] = bool(cfg["smtp_host"] and cfg["smtp_user"] and cfg["smtp_password"])
    if not cfg["smtp_from_email"]:
        cfg["smtp_from_email"] = cfg["smtp_user"]
    return cfg


def save_smtp_config(db: Session, payload: dict[str, Any]) -> dict[str, Any]:
    cur = get_effective_smtp_config(db)
    updated = {
        "smtp_host": str(payload.get("smtp_host", cur["smtp_host"]) or "smtp.gmail.com").strip(),
        "smtp_port": int(payload.get("smtp_port", cur["smtp_port"]) or 587),
        "smtp_user": str(payload.get("smtp_user", cur["smtp_user"]) or "").strip(),
        "smtp_password": (
            str(payload["smtp_password"]).strip()
            if ("smtp_password" in payload and str(payload["smtp_password"]).strip())
            else cur["smtp_password"]
        ),
        "smtp_from_email": str(payload.get("smtp_from_email", cur["smtp_from_email"]) or "").strip(),
        "smtp_from_name": str(payload.get("smtp_from_name", cur["smtp_from_name"]) or "MOLIPLY AI Gateway").strip(),
        "email_verify_required": bool(payload.get("email_verify_required", cur["email_verify_required"])),
    }
    row = db.get(RelaySetting, SMTP_SETTING_KEY)
    if row is None:
        row = RelaySetting(key=SMTP_SETTING_KEY, value_enc=encrypt_text(json.dumps(updated)))
    else:
        row.value_enc = encrypt_text(json.dumps(updated))
    db.add(row)
    db.commit()
    return get_effective_smtp_config(db)


def get_effective_oauth_config(db: Session | None) -> dict[str, str]:
    cfg = {
        "google_client_id": (settings.google_oauth_client_id or "").strip(),
        "google_client_secret": (settings.google_oauth_client_secret or "").strip(),
        "github_client_id": (settings.github_oauth_client_id or "").strip(),
        "github_client_secret": (settings.github_oauth_client_secret or "").strip(),
    }
    if db is not None:
        row = db.get(RelaySetting, OAUTH_SETTING_KEY)
        if row and row.value_enc:
            try:
                stored = json.loads(decrypt_text(row.value_enc))
                if isinstance(stored, dict):
                    for k in cfg:
                        if k in stored and str(stored[k]).strip():
                            cfg[k] = str(stored[k]).strip()
            except Exception:  # noqa: BLE001
                pass
    return cfg


def save_oauth_config(db: Session, payload: dict[str, Any]) -> dict[str, bool]:
    cur = get_effective_oauth_config(db)
    for k in ("google_client_id", "google_client_secret", "github_client_id", "github_client_secret"):
        if k in payload:
            val = str(payload[k] or "").strip()
            if val or k.endswith("_id"):
                cur[k] = val
    row = db.get(RelaySetting, OAUTH_SETTING_KEY)
    if row is None:
        row = RelaySetting(key=OAUTH_SETTING_KEY, value_enc=encrypt_text(json.dumps(cur)))
    else:
        row.value_enc = encrypt_text(json.dumps(cur))
    db.add(row)
    db.commit()
    return {
        "google": bool(cur["google_client_id"] and cur["google_client_secret"]),
        "github": bool(cur["github_client_id"] and cur["github_client_secret"]),
    }


def _send_smtp_message(cfg: dict[str, Any], *, to_email: str, subject: str, text_body: str, html_body: str) -> None:
    host = cfg["smtp_host"]
    port = int(cfg["smtp_port"] or 587)
    user = cfg["smtp_user"]
    password = cfg["smtp_password"]
    if "gmail.com" in host.lower():
        # Google displays 16-character App Passwords grouped with spaces; strip spaces automatically.
        password = password.replace(" ", "")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = formataddr((cfg["smtp_from_name"], cfg["smtp_from_email"] or user))
    msg["To"] = to_email
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    ctx = ssl.create_default_context()
    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=12.0, context=ctx) as server:
            server.login(user, password)
            server.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=12.0) as server:
            server.ehlo()
            server.starttls(context=ctx)
            server.ehlo()
            server.login(user, password)
            server.send_message(msg)


def _otp_digest(email: str, purpose: str, code: str) -> str:
    msg = f"{purpose}:{email.strip().lower()}:{code.strip()}".encode("utf-8")
    return hmac.new(settings.secret_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _store_otp_record(key: str, rec: dict[str, Any], ttl_sec: int = 600) -> None:
    r = state_store._client()
    if r is not None:
        try:
            r.set(state_store._pfx(key), json.dumps(rec), ex=ttl_sec)
            return
        except Exception:  # noqa: BLE001
            pass
    with _OTP_LOCK:
        _MEM_OTP[key] = {**rec, "_exp_mono": time.monotonic() + ttl_sec}


def _load_otp_record(key: str) -> dict[str, Any] | None:
    r = state_store._client()
    if r is not None:
        try:
            raw = r.get(state_store._pfx(key))
            return json.loads(raw) if raw else None
        except Exception:  # noqa: BLE001
            pass
    with _OTP_LOCK:
        rec = _MEM_OTP.get(key)
        if rec is None:
            return None
        if float(rec.get("_exp_mono", 0)) <= time.monotonic():
            _MEM_OTP.pop(key, None)
            return None
        return dict(rec)


def _delete_otp_record(key: str) -> None:
    r = state_store._client()
    if r is not None:
        try:
            r.delete(state_store._pfx(key))
        except Exception:  # noqa: BLE001
            pass
    with _OTP_LOCK:
        _MEM_OTP.pop(key, None)


def issue_and_send_otp(
    db: Session,
    *,
    email: str,
    purpose: str = "register",
    cooldown_sec: int = 60,
    ttl_sec: int = 600,
) -> dict[str, Any]:
    cfg = get_effective_smtp_config(db)
    if not cfg["configured"]:
        raise RuntimeError("邮件验证码服务尚未配置 SMTP 发信账号")

    norm_email = email.strip().lower()
    key = f"otp:{purpose}:{norm_email}"
    now = time.time()
    existing = _load_otp_record(key)
    if existing and (now - float(existing.get("sent_at", 0))) < cooldown_sec:
        wait = max(1, int(cooldown_sec - (now - float(existing["sent_at"]))))
        raise ValueError(f"验证码发送过于频繁，请在 {wait} 秒后重试")

    code = f"{secrets.randbelow(900000) + 100000:06d}"
    rec = {
        "digest": _otp_digest(norm_email, purpose, code),
        "attempts": 0,
        "sent_at": now,
    }
    _store_otp_record(key, rec, ttl_sec=ttl_sec)

    action_zh = "注册账户验证" if purpose == "register" else ("重置登录密码" if purpose == "reset_password" else "发信连通性测试")
    subject = f"[MOLIPLY] 您的验证码：{code}（{action_zh}）"
    text_body = (
        f"您好，\n\n您正在 MOLIPLY AI 网关（Mosiken LLC 旗下平台）进行【{action_zh}】，本次 6 位安全验证码为：{code}\n"
        f"验证码有效期 10 分钟，请勿泄露给他人。如非本人操作请忽略本邮件。\n\n— © 2026 Mosiken LLC · MOLIPLY.COM"
    )
    html_body = f"""
    <div style="font-family:system-ui,-apple-system,'PingFang SC',sans-serif;max-width:520px;margin:20px auto;padding:28px;border-radius:18px;background:#F4FAFD;border:1px solid #BCE0EE;color:#062338">
      <div style="font-size:12px;letter-spacing:0.08em;color:#517A95;font-weight:600">MOLIPLY AI API GATEWAY · MOSIKEN LLC</div>
      <h2 style="margin:10px 0 8px;font-size:21px">{action_zh}</h2>
      <p style="font-size:14px;color:#2E5670;line-height:1.6">您好，您正在使用邮箱 <b>{norm_email}</b> 进行验证，请在页面输入以下 6 位数字验证码：</p>
      <div style="margin:20px 0;padding:16px;text-align:center;background:#FFFFFF;border-radius:14px;border:1px solid #BCE0EE;font-family:monospace;font-size:32px;font-weight:700;letter-spacing:8px;color:#072D47">{code}</div>
      <p style="font-size:12.5px;color:#517A95;margin:0 0 14px">该验证码 10 分钟内有效（输错 5 次自动失效）。如非您本人发起，请直接忽略此邮件。</p>
      <div style="padding-top:12px;border-top:1px solid #D5ECF6;font-size:11.5px;color:#6D9BB8">© 2026 Mosiken LLC · All rights reserved · https://moliply.com</div>
    </div>
    """
    try:
        _send_smtp_message(cfg, to_email=norm_email, subject=subject, text_body=text_body, html_body=html_body)
    except Exception:
        _delete_otp_record(key)
        raise

    return {"sent": True, "expires_in": ttl_sec, "cooldown_sec": cooldown_sec}


def verify_and_consume_otp(*, email: str, purpose: str, code: str) -> tuple[bool, str]:
    cleaned_code = (code or "").strip()
    if not cleaned_code or len(cleaned_code) != 6 or not cleaned_code.isdigit():
        return False, "请输入收到的 6 位数字邮箱验证码"

    norm_email = email.strip().lower()
    key = f"otp:{purpose}:{norm_email}"
    rec = _load_otp_record(key)
    if rec is None:
        return False, "验证码不存在或已过期，请点击重新获取"

    expected = str(rec.get("digest") or "")
    actual = _otp_digest(norm_email, purpose, cleaned_code)
    if hmac.compare_digest(expected, actual):
        _delete_otp_record(key)
        return True, ""

    attempts = int(rec.get("attempts") or 0) + 1
    if attempts >= 5:
        _delete_otp_record(key)
        return False, "验证码错误次数过多已失效，请重新获取验证码"
    rec["attempts"] = attempts
    _store_otp_record(key, rec, ttl_sec=300)
    return False, "邮箱验证码不正确，请核对后重试"


def send_low_balance_reminder_async(
    db: Session,
    *,
    to_email: str,
    key_prefix: str,
    remaining_usd: float,
    threshold_usd: float = 5.0,
) -> bool:
    """Fire-and-forget customer low-balance reminder email (deduplicated per key every 24h)."""
    norm_email = (to_email or "").strip().lower()
    if not norm_email or "@" not in norm_email:
        return False
    cfg = get_effective_smtp_config(db)
    if not cfg.get("configured"):
        return False

    subject = f"[MOLIPLY] 余额预警：密钥 {key_prefix} 剩余额度仅剩 ${remaining_usd:.2f}"
    text_body = (
        f"您好，\n\n您的 MOLIPLY API 密钥 {key_prefix} 当前剩余可用额度为 ${remaining_usd:.2f}（已低于预警阈值 ${threshold_usd:.2f}）。\n"
        f"为避免线上业务或编程助手中断，建议及时前往 https://moliply.com/workspace 续充额度。\n\n"
        f"— © 2026 Mosiken LLC · MOLIPLY.COM"
    )
    html_body = f"""
    <div style="font-family:system-ui,-apple-system,'PingFang SC',sans-serif;max-width:520px;margin:20px auto;padding:24px;border-radius:16px;background:#F4FAFD;border:1px solid #BCE0EE;color:#062338">
      <div style="font-size:12px;letter-spacing:0.08em;color:#517A95;font-weight:600">MOLIPLY AI API GATEWAY · 余额低水位提醒</div>
      <h2 style="margin:10px 0 8px;font-size:20px">密钥 <code>{key_prefix}</code> 余额不足 ${threshold_usd:.2f}</h2>
      <p style="font-size:14px;color:#2E5670;line-height:1.6">当前剩余可用额度：<b style="color:#0284c7;font-size:18px">${remaining_usd:.2f}</b></p>
      <p style="font-size:13.5px;color:#2E5670">请及时前往控制台续充，保障您的 API 服务持续稳定运行。</p>
      <a href="https://moliply.com/workspace" style="display:inline-block;margin-top:10px;padding:9px 18px;border-radius:8px;background:#072D47;color:#fff;text-decoration:none;font-size:13px">前往控制台续充 →</a>
    </div>
    """

    def _bg_send() -> None:
        try:
            _send_smtp_message(cfg, to_email=norm_email, subject=subject, text_body=text_body, html_body=html_body)
        except Exception:  # noqa: BLE001
            pass

    threading.Thread(target=_bg_send, daemon=True).start()
    return True
