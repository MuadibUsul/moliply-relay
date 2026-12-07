"""API key lifecycle, atomic credit reserve/settle, group resolution, and rate limiting.

Key invariants:
- Plaintext keys (`sk-moliply-...`) are returned exactly once at issuance and
  never stored in the database; only SHA-256 hashes are persisted.
- Balance changes use atomic SQL increments.
- A durable reservation is consumed in the same transaction as settlement and
  its usage record. Expiry allows recovery after a worker stops.
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta
from decimal import Decimal

from sqlalchemy import case, delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import settings
from app.engine import router as channel_router
from app.engine.state_store import state_store
from app.models import RelayApiKey, RelayCreditReservation, RelayGroup, RelayUsageLog, RelayUser, utcnow

KEY_PREFIX = "sk-moliply-"
DEFAULT_RESERVE_USD = Decimal("0.050000")

_REVOKED_HASHES: set[str] = set()


def hash_api_key(plaintext_key: str) -> str:
    return hashlib.sha256(plaintext_key.strip().encode("utf-8")).hexdigest()


def reset_runtime_state() -> None:
    """Clear in-memory revocation set and state store buckets (for unit tests)."""
    _REVOKED_HASHES.clear()
    state_store.reset_all()


def issue_relay_key(
    db: Session,
    *,
    credit_limit_usd: Decimal | float | str,
    label: str = "",
    owner_email: str = "",
    order_no: str = "",
    group_slug: str = "",
    rpm_limit: int = 60,
    tpm_limit: int = 150_000,
    valid_days: int | None = None,
    allowed_protocols: list[str] | None = None,
    allowed_models: list[str] | None = None,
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
        group_slug=(group_slug or "").strip().lower()[:48],
        credit_limit_usd=Decimal(str(credit_limit_usd)).quantize(Decimal("0.000001")),
        used_usd=Decimal("0"),
        reserved_usd=Decimal("0"),
        rpm_limit=max(1, int(rpm_limit)),
        tpm_limit=max(1000, int(tpm_limit)),
        allowed_protocols=allowed_protocols or ["anthropic", "openai", "gemini"],
        allowed_models=allowed_models or ["*"],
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


def resolve_effective_group(
    db: Session,
    api_key: RelayApiKey,
) -> tuple[str, RelayUser | None, RelayGroup | None]:
    """Resolve `(group_slug, owner_user, group_row)` for an API key."""
    user: RelayUser | None = None
    if api_key.owner_email:
        user = db.query(RelayUser).filter(RelayUser.email == api_key.owner_email).first()
    slug = (api_key.group_slug or (user.group_slug if user else "") or "default").strip().lower() or "default"
    grp = db.get(RelayGroup, slug)
    if grp is None and slug != "default":
        grp = db.get(RelayGroup, "default")
    return slug, user, grp


def check_key_rpm(key_id: int, rpm_limit: int) -> tuple[bool, float]:
    """Per-key smooth token bucket rate limiter backed by StateStore (Redis/memory)."""
    return state_store.check_rpm("key", key_id, rpm_limit)


def _hold_balance(db: Session, key_id: int, amount: Decimal) -> bool:
    stmt = (
        update(RelayApiKey)
        .where(
            RelayApiKey.id == key_id,
            RelayApiKey.status == "ACTIVE",
            (RelayApiKey.used_usd + RelayApiKey.reserved_usd + amount) <= RelayApiKey.credit_limit_usd,
        )
        .values(
            reserved_usd=RelayApiKey.reserved_usd + amount,
            last_used_at=utcnow(),
        )
    )
    return db.execute(stmt).rowcount == 1


def reserve_credit(
    db: Session,
    key_id: int,
    estimate_usd: Decimal = DEFAULT_RESERVE_USD,
    *,
    req_id: str,
) -> bool:
    """Reserve estimated credit and persist its lease in one transaction."""
    est = max(Decimal("0.000001"), Decimal(estimate_usd)).quantize(Decimal("0.000001"))
    if not _hold_balance(db, key_id, est):
        db.rollback()
        return False

    db.add(RelayCreditReservation(
        request_id=req_id, api_key_id=key_id, reserved_usd=est, expires_at=_reservation_deadline(),
    ))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        duplicate = db.get(RelayCreditReservation, req_id) is not None
        db.rollback()
        if not duplicate:
            raise
        return False
    return True


def _reservation_deadline() -> datetime:
    return utcnow() + timedelta(seconds=max(600, settings.stream_read_timeout_sec + 120))


def increase_credit_reservation(db: Session, key_id: int, req_id: str, previous: Decimal, required: Decimal) -> bool:
    """Extend the existing hold before dispatching a more expensive fallback."""
    if required <= previous:
        return True
    changed = db.execute(
        update(RelayCreditReservation).where(
            RelayCreditReservation.request_id == req_id,
            RelayCreditReservation.api_key_id == key_id,
            RelayCreditReservation.reserved_usd == previous,
        ).values(reserved_usd=required, expires_at=_reservation_deadline())
    )
    if changed.rowcount != 1 or not _hold_balance(db, key_id, required - previous):
        db.rollback()
        return False
    db.commit()
    return True


def renew_credit_reservation(db: Session, req_id: str) -> None:
    db.execute(
        update(RelayCreditReservation).where(RelayCreditReservation.request_id == req_id)
        .values(expires_at=_reservation_deadline())
    )
    db.commit()


def settle_credit(
    db: Session,
    key_id: int,
    *,
    actual_cost_usd: Decimal,
    req_id: str,
    usage_log: RelayUsageLog | None = None,
) -> bool:
    """Consume the hold, debit actual usage, and write its usage record atomically."""
    rel = db.execute(
        delete(RelayCreditReservation)
        .where(RelayCreditReservation.request_id == req_id, RelayCreditReservation.api_key_id == key_id)
        .returning(RelayCreditReservation.reserved_usd)
    ).scalar_one_or_none()
    if rel is None:
        db.rollback()
        return False

    cost = max(Decimal("0"), Decimal(actual_cost_usd)).quantize(Decimal("0.000001"))
    now = utcnow()

    new_reserved_expr = case(
        (RelayApiKey.reserved_usd >= rel, RelayApiKey.reserved_usd - rel),
        else_=Decimal("0"),
    )
    new_used_expr = RelayApiKey.used_usd + cost
    new_status_expr = case(
        (
            (RelayApiKey.status == "ACTIVE") & (new_used_expr >= RelayApiKey.credit_limit_usd),
            "EXHAUSTED",
        ),
        else_=RelayApiKey.status,
    )

    stmt = (
        update(RelayApiKey)
        .where(RelayApiKey.id == key_id)
        .values(
            reserved_usd=new_reserved_expr,
            used_usd=new_used_expr,
            status=new_status_expr,
            last_used_at=now,
        )
    )
    db.execute(stmt)
    pause = None
    if usage_log is not None:
        usage_log.cost_usd = cost
        pause = channel_router.record_channel_spend(db, usage_log.channel_id, usage_log.upstream_cost_usd)
        db.add(usage_log)
    db.commit()
    if pause is not None:
        channel_router.notify_channel_budget_pause(pause)

    # Proactive customer low-balance reminder (< $5.00, deduplicated 24h per key)
    try:
        key_row = db.get(RelayApiKey, key_id)
        if key_row is not None and key_row.owner_email and Decimal(key_row.credit_limit_usd or 0) >= Decimal("5.0"):
            rem = max(Decimal("0"), Decimal(key_row.credit_limit_usd or 0) - Decimal(key_row.used_usd or 0))
            if rem < Decimal("5.0") and state_store.acquire_dedup_window(f"low_bal:{key_id}", 86400):
                from app import email_service

                email_service.send_low_balance_reminder_async(
                    db,
                    to_email=key_row.owner_email,
                    key_prefix=key_row.key_prefix,
                    remaining_usd=float(rem),
                    threshold_usd=5.0,
                )
    except Exception:  # noqa: BLE001
        pass
    return True


def reap_expired_reservations(db: Session, *, now: datetime | None = None) -> int:
    deadline = now or utcnow()
    expired = (
        select(RelayCreditReservation.request_id)
        .where(RelayCreditReservation.expires_at <= deadline)
        .order_by(RelayCreditReservation.expires_at, RelayCreditReservation.request_id)
        .limit(500)
    )
    rows = db.execute(
        delete(RelayCreditReservation)
        .where(RelayCreditReservation.expires_at <= deadline, RelayCreditReservation.request_id.in_(expired))
        .returning(RelayCreditReservation.api_key_id, RelayCreditReservation.reserved_usd)
    ).all()
    totals: dict[int, Decimal] = {}
    for key_id, amount in rows:
        totals[key_id] = totals.get(key_id, Decimal("0")) + amount
    for key_id, amount in sorted(totals.items()):
        _release_reserved_balance(db, key_id, amount)
    db.commit()
    return len(rows)


def _release_reserved_balance(db: Session, key_id: int, rel: Decimal) -> None:
    new_reserved_expr = case(
        (RelayApiKey.reserved_usd >= rel, RelayApiKey.reserved_usd - rel),
        else_=Decimal("0"),
    )
    db.execute(update(RelayApiKey).where(RelayApiKey.id == key_id).values(reserved_usd=new_reserved_expr))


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


def freeze_key_for_risk(db: Session, key_id: int) -> bool:
    """Temporarily freeze an API key due to anomalous spend velocity (`FROZEN_RISK`)."""
    row = db.get(RelayApiKey, key_id)
    if row is None or row.status == "REVOKED":
        return False
    row.status = "FROZEN_RISK"
    _REVOKED_HASHES.add(row.key_hash)
    db.add(row)
    db.commit()
    return True


def unfreeze_key(db: Session, key_id: int) -> bool:
    row = db.get(RelayApiKey, key_id)
    if row is None or row.status != "FROZEN_RISK":
        return False
    row.status = "ACTIVE" if row.used_usd < row.credit_limit_usd else "EXHAUSTED"
    _REVOKED_HASHES.discard(row.key_hash)
    db.add(row)
    db.commit()
    return True


def revoke_key(db: Session, key_id: int) -> bool:
    row = db.get(RelayApiKey, key_id)
    if row is None:
        return False
    row.status = "REVOKED"
    _REVOKED_HASHES.add(row.key_hash)
    db.add(row)
    db.commit()
    return True


def rotate_relay_key(db: Session, key_id: int, *, owner_email: str | None = None) -> tuple[RelayApiKey, str] | None:
    """Atomically rotate an API key's secret while preserving its balance, group, and usage logs."""
    q = db.query(RelayApiKey).filter(RelayApiKey.id == key_id)
    if owner_email is not None:
        q = q.filter(RelayApiKey.owner_email == owner_email)
    row = q.first()
    if row is None or row.status in {"REVOKED", "FROZEN_RISK"}:
        return None

    old_hash = row.key_hash
    raw_secret = secrets.token_urlsafe(24).replace("-", "").replace("_", "")[:32]
    plaintext = f"{KEY_PREFIX}{raw_secret}"
    new_hash = hash_api_key(plaintext)

    row.key_prefix = plaintext[:18]
    row.key_hash = new_hash
    db.add(row)
    db.commit()
    db.refresh(row)

    _REVOKED_HASHES.add(old_hash)
    _REVOKED_HASHES.discard(new_hash)
    return row, plaintext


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
        f"DELIVERY_MODE=NEW_KEY\n"
        f"CREDIT_USD={credit_usd:.2f}\n"
        f"CLAUDE_CODE_CMD=export ANTHROPIC_BASE_URL={base} ANTHROPIC_AUTH_TOKEN={plaintext_key}\n"
        f"OPENAI_BASE_URL={base}/v1\n"
    )


def format_topup_delivery_payload(
    key_prefix: str,
    *,
    added_usd: Decimal,
    total_remaining_usd: Decimal,
    api_base: str = "https://moliply.com",
) -> str:
    """Structured delivery text when topping up an existing same-email RelayApiKey."""
    base = api_base.rstrip("/")
    return (
        f"API_BASE={base}\n"
        f"API_KEY={key_prefix}... (已自动续充至同邮箱已有密钥)\n"
        f"DELIVERY_MODE=AUTO_TOPUP\n"
        f"KEY_PREFIX={key_prefix}\n"
        f"ADDED_USD={added_usd:.2f}\n"
        f"CREDIT_USD={total_remaining_usd:.2f}\n"
        f"CLAUDE_CODE_CMD=# 免改环境变量：同邮箱主密钥 {key_prefix}... 已实时到账 +${added_usd:.2f}（当前可用 ${total_remaining_usd:.2f}）\n"
        f"OPENAI_BASE_URL={base}/v1\n"
    )
