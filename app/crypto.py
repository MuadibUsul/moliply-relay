"""AES-256-GCM encryption, scrypt password hashing, and HS256 JWT helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import time
from typing import Any

import jwt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import settings

_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1


def _aes_key() -> bytes:
    raw = (settings.master_aes_key or "").strip()
    if raw:
        key = base64.b64decode(raw)
        if len(key) == 32:
            return key
    return hashlib.sha256(f"moliply-relay-aes:{settings.secret_key}".encode("utf-8")).digest()


def encrypt_text(plaintext: str) -> str:
    if not plaintext:
        return ""
    nonce = os.urandom(12)
    ct = AESGCM(_aes_key()).encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.urlsafe_b64encode(nonce + ct).decode("ascii")


def decrypt_text(ciphertext: str) -> str:
    if not ciphertext:
        return ""
    raw = base64.urlsafe_b64decode(ciphertext.encode("ascii"))
    nonce, ct = raw[:12], raw[12:]
    return AESGCM(_aes_key()).decrypt(nonce, ct, None).decode("utf-8")


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
    return f"scrypt${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algo, salt_b64, dig_b64 = encoded.split("$", 2)
        if algo != "scrypt":
            return False
        cand = hashlib.scrypt(
            password.encode("utf-8"),
            salt=base64.b64decode(salt_b64),
            n=_SCRYPT_N,
            r=_SCRYPT_R,
            p=_SCRYPT_P,
            dklen=32,
        )
        return hmac.compare_digest(cand, base64.b64decode(dig_b64))
    except Exception:  # noqa: BLE001
        return False


def create_jwt(subject: str, role: str, ttl_seconds: int = 86400 * 7) -> tuple[str, int]:
    now = int(time.time())
    token = jwt.encode(
        {"sub": subject, "role": role, "iat": now, "exp": now + ttl_seconds},
        settings.secret_key,
        algorithm="HS256",
    )
    return token, ttl_seconds


def decode_jwt(token: str) -> dict[str, Any] | None:
    try:
        return jwt.decode(token, settings.secret_key, algorithms=["HS256"])
    except Exception:  # noqa: BLE001
        return None
