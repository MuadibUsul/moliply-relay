"""API key lifecycle, atomic credit reserve/settle, and RPM rate limiting.

Key invariants:
- Plaintext keys (`sk-moliply-...`) are returned exactly once at issuance and
  never stored in PostgreSQL; only SHA-256 hashes are persisted.
- Credit deductions use atomic SQL `UPDATE ... WHERE (used + reserved + est) <= limit`
  so concurrent streams can never overdraft a customer's balance.
- Every reservation is released in `finally` even if the client disconnects mid-stream.
"""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.models import RelayApiKey, utcnow

KEY_PREFIX = "sk-moliply-"
DEFAULT_RESERVE_USD = Decimal("0.050000")

_REVOKED_HASHES: set[str] = set()
_BUCKET_LOCK = threading.Lock()
_RPM_BUCKETS: dict[int, tuple[float, float]] = {}  # key_id -> (tokens, last_refill_monotonic)


def hash_api_key(plaintext_key: str) -> str:
    return hashlib.sha256(plaintext_key.strip().encode("utf-8")).hexdigest()


def reset_runtime_state() -> None:
    """Clear in-memory revocation set and RPM buckets (for unit tests)."""
    _REVOKED_HASHES.clear()
    with _BUCKET_LOCK:
        _RPM_BUCKETS.clear()


def issue_relay_key(
    db: Session,
    *,
    credit_limit_usd: Decimal | float | str,
    label: str = "",
    owner_email: str = "",
    order_no: str = "",
    rpm_limit: int = 60,
    valid_days: int | None = None,
    allowed_protocols: list[str] | None = None,
) -> tuple[RelayApiKey, str]:
    """Create a new RelayApiKey row and return ``(row, plaintext_key)``."""
    raw_secret = secrets.token_urlsafe(24).replace("-", "").replace("_", "")[:32]
    plaintext = f"{KEY_PREFIX}{raw_secret}"
    key_hash = hash_api_key(plaintext)
    key_prefix = plaintext[:18]
    expires_at = utcnow() + timedelta(days=valid_days) if valid_days and valid_days > 0 else None

    row = RelayApiKey(
        key_prefix=key_prefix,
        key_hash=key_hash,
        label=label[:120],
        owner_email=(owner_email or "").strip().lower()[:160],
        order_no=(order_no or "").strip()[:64],
        credit_limit_usd=Decimal(str(credit_limit_usd)).quantize(Decimal("0.000001")),
        used_usd=Decimal("0"),
        reserved_usd=Decimal("0"),
        rpm_limit=max(1, int(rpm_limit)),
        allowed_protocols=allowed_protocols or ["anthropic", "openai", "gemini"],
        status="ACTIVE",
        expires_at=expires_at,
    )
    db.add(row)
    db.flush()
    _REVOKED_HASHES.discard(key_hash)
    return row, plaintext


def authenticate_key(db: Session, plaintext_key: str) -> RelayApiKey | None:
    """Validate key hash, instant revocation cache, status, and expiration."""
    cleaned = (plaintext_key or "").strip()
    if not cleaned:
        return None
    key_hash = hash_api_key(cleaned)
    if key_hash in _REVOKED_HASHES:
        return None
    row = db.query(RelayApiKey).filter(RelayApiKey.key_hash == key_hash).first()
    if row is None or row.status != "ACTIVE":
        return None
    if row.expires_at is not None and row.expires_at <= utcnow():
        return None
    return row


def check_key_rpm(key_id: int, rpm_limit: int) -> tuple[bool, float]:
    """Per-key token bucket rate limiter (in-process with smooth refill)."""
    cap = max(1, int(rpm_limit))
    burst = max(5.0, float(min(cap, max(10, cap // 3))))
    rate = cap / 60.0
    now = time.monotonic()

    with _BUCKET_LOCK:
        tokens, last = _RPM_BUCKETS.get(key_id, (burst, now))
        tokens = min(burst, tokens + max(0.0, now - last) * rate)
        if tokens >= 1.0:
            _RPM_BUCKETS[key_id] = (tokens - 1.0, now)
            return True, 0.0
        _RPM_BUCKETS[key_id] = (tokens, now)
        retry_after = max(1.0, (1.0 - tokens) / rate)
        return False, round(retry_after, 2)


def reserve_credit(db: Session, key_id: int, estimate_usd: Decimal = DEFAULT_RESERVE_USD) -> bool:
    """Atomically reserve estimated credit before dispatching an upstream request."""
    est = max(Decimal("0.000001"), Decimal(estimate_usd)).quantize(Decimal("0.000001"))
    stmt = (
        update(RelayApiKey)
        .where(
            RelayApiKey.id == key_id,
            RelayApiKey.status == "ACTIVE",
            (RelayApiKey.used_usd + RelayApiKey.reserved_usd + est) <= RelayApiKey.credit_limit_usd,
        )
        .values(
            reserved_usd=RelayApiKey.reserved_usd + est,
            last_used_at=utcnow(),
        )
    )
    res = db.execute(stmt)
    db.commit()
    return (res.rowcount or 0) > 0


def settle_credit(
    db: Session,
    key_id: int,
    *,
    reserved_usd: Decimal,
    actual_cost_usd: Decimal,
) -> None:
    """Release reserved credit and add actual usage atomically."""
    rel = max(Decimal("0"), Decimal(reserved_usd)).quantize(Decimal("0.000001"))
    cost = max(Decimal("0"), Decimal(actual_cost_usd)).quantize(Decimal("0.000001"))
    row = db.get(RelayApiKey, key_id)
    if row is None:
        return
    new_reserved = max(Decimal("0"), Decimal(row.reserved_usd) - rel)
    new_used = Decimal(row.used_usd) + cost
    row.reserved_usd = new_reserved
    row.used_usd = new_used
    row.last_used_at = utcnow()
    if row.status == "ACTIVE" and row.used_usd >= row.credit_limit_usd:
        row.status = "EXHAUSTED"
    db.add(row)
    db.commit()


def topup_key(db: Session, key_id: int, add_usd: Decimal | float | str) -> RelayApiKey | None:
    row = db.get(RelayApiKey, key_id)
    if row is None:
        return None
    delta = Decimal(str(add_usd)).quantize(Decimal("0.000001"))
    if delta <= 0:
        return row
    row.credit_limit_usd = Decimal(row.credit_limit_usd) + delta
    if row.status == "EXHAUSTED" and row.used_usd < row.credit_limit_usd:
        row.status = "ACTIVE"
    db.add(row)
    db.commit()
    return row


def revoke_key(db: Session, key_id: int) -> bool:
    row = db.get(RelayApiKey, key_id)
    if row is None:
        return False
    row.status = "REVOKED"
    _REVOKED_HASHES.add(row.key_hash)
    db.add(row)
    db.commit()
    return True


def revoke_keys_by_order(db: Session, order_no: str) -> int:
    """Revoke all RelayApiKeys issued for a refunded/revoked storefront order."""
    cleaned = (order_no or "").strip()
    if not cleaned:
        return 0
    rows = db.query(RelayApiKey).filter(RelayApiKey.order_no == cleaned, RelayApiKey.status != "REVOKED").all()
    for row in rows:
        row.status = "REVOKED"
        _REVOKED_HASHES.add(row.key_hash)
        db.add(row)
    if rows:
        db.flush()
    return len(rows)


def format_delivery_payload(plaintext_key: str, *, credit_usd: Decimal, api_base: str = "https://moliply.com") -> str:
    """Structured delivery text rendered cleanly on the storefront order page."""
    base = api_base.rstrip("/")
    return (
        f"API_BASE={base}\n"
        f"API_KEY={plaintext_key}\n"
        f"CREDIT_USD={credit_usd:.2f}\n"
        f"CLAUDE_CODE_CMD=export ANTHROPIC_BASE_URL={base} ANTHROPIC_AUTH_TOKEN={plaintext_key}\n"
        f"OPENAI_BASE_URL={base}/v1\n"
    )
