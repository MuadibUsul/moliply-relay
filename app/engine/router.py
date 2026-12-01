"""Priority/weighted channel router with sticky affinity, concurrency caps, and circuit breaker.

Enables hybrid pools: e.g. high-priority low-cost subscription reverse-proxy
channels (each protected by `max_concurrency=2` & `rpm_limit=15`) with seamless
overflow to commercial API key channels at lower priority.
"""

from __future__ import annotations

import random
import threading
import time
from datetime import timedelta
from typing import Iterable

from sqlalchemy.orm import Session

from app.models import RelayChannel, utcnow
from app.alerts import send_ops_alert

_LOCK = threading.Lock()
_INFLIGHT: dict[int, int] = {}
_CHANNEL_RPM: dict[int, tuple[float, float]] = {}  # channel_id -> (tokens, last_monotonic)
_STICKY_AFFINITY: dict[tuple[int, str, str], tuple[int, float]] = {}  # (key_id, protocol, model) -> (channel_id, expires_at)

CIRCUIT_FAILURE_THRESHOLD = 3
CIRCUIT_COOLDOWN_SECONDS = 60


def reset_router_state() -> None:
    """Clear in-memory concurrency counters, RPM buckets, and sticky affinity (tests)."""
    with _LOCK:
        _INFLIGHT.clear()
        _CHANNEL_RPM.clear()
        _STICKY_AFFINITY.clear()


def _model_supported(channel: RelayChannel, model: str) -> bool:
    patterns = channel.models_json or []
    if not patterns:
        return True
    target = (model or "").strip().lower()
    for pat in patterns:
        p = str(pat).strip().lower()
        if p == "*" or p == target:
            return True
        if p.endswith("*") and target.startswith(p[:-1]):
            return True
    return False


def _channel_available_now(channel: RelayChannel, now_dt) -> bool:
    if channel.status == "ACTIVE":
        return True
    if channel.status == "CIRCUIT_OPEN":
        if channel.cooldown_until is None or channel.cooldown_until <= now_dt:
            # Half-open: eligible for a probe request.
            return True
    return False


def _check_channel_rpm_locked(channel_id: int, rpm_limit: int) -> bool:
    if rpm_limit <= 0:
        return True
    cap = float(max(1, rpm_limit))
    burst = max(2.0, min(cap, max(5.0, cap / 4.0)))
    rate = cap / 60.0
    now = time.monotonic()
    tokens, last = _CHANNEL_RPM.get(channel_id, (burst, now))
    tokens = min(burst, tokens + max(0.0, now - last) * rate)
    if tokens >= 1.0:
        _CHANNEL_RPM[channel_id] = (tokens - 1.0, now)
        return True
    _CHANNEL_RPM[channel_id] = (tokens, now)
    return False


def acquire_channel_slot(channel: RelayChannel) -> bool:
    """Reserve an in-flight concurrency slot + RPM token for a channel."""
    max_conc = max(1, int(channel.max_concurrency or 10))
    with _LOCK:
        cur = _INFLIGHT.get(channel.id, 0)
        if cur >= max_conc:
            return False
        if not _check_channel_rpm_locked(channel.id, int(channel.rpm_limit or 0)):
            return False
        _INFLIGHT[channel.id] = cur + 1
        return True


def release_channel_slot(channel_id: int) -> None:
    with _LOCK:
        cur = _INFLIGHT.get(channel_id, 0)
        if cur <= 1:
            _INFLIGHT.pop(channel_id, None)
        else:
            _INFLIGHT[channel_id] = cur - 1


def channel_inflight_count(channel_id: int) -> int:
    with _LOCK:
        return _INFLIGHT.get(channel_id, 0)


def select_channel(
    db: Session,
    *,
    protocol: str,
    model: str,
    api_key_id: int,
    exclude_ids: Iterable[int] = (),
) -> RelayChannel | None:
    """Select and acquire a slot on the best eligible channel.

    Order of preference:
      1. Sticky affinity channel for `(api_key_id, protocol, model)` if still healthy & has capacity;
      2. Highest-priority tier (`priority` ascending: smaller number = higher priority),
         weighted random selection within the tier.
    """
    excluded = set(exclude_ids)
    now_dt = utcnow()
    rows = (
        db.query(RelayChannel)
        .filter(
            RelayChannel.protocol == protocol,
            RelayChannel.status.in_(["ACTIVE", "CIRCUIT_OPEN"]),
        )
        .all()
    )
    candidates = [
        ch
        for ch in rows
        if ch.id not in excluded
        and _channel_available_now(ch, now_dt)
        and _model_supported(ch, model)
    ]
    if not candidates:
        return None

    by_id = {ch.id: ch for ch in candidates}
    affinity_key = (api_key_id, protocol, (model or "").strip().lower())

    # 1. Try sticky session affinity first (maximizes Prompt Caching hit rate).
    with _LOCK:
        sticky = _STICKY_AFFINITY.get(affinity_key)
    if sticky is not None:
        ch_id, exp = sticky
        if exp > time.monotonic() and ch_id in by_id:
            ch = by_id[ch_id]
            if acquire_channel_slot(ch):
                return ch

    # 2. Group by priority (lower integer = higher priority; e.g., subscription pool = 1, API key fallback = 10).
    tiers: dict[int, list[RelayChannel]] = {}
    for ch in candidates:
        tiers.setdefault(int(ch.priority or 10), []).append(ch)

    for prio in sorted(tiers.keys()):
        pool = list(tiers[prio])
        while pool:
            weights = [max(1, int(c.weight or 1)) for c in pool]
            chosen = random.choices(pool, weights=weights, k=1)[0]
            if acquire_channel_slot(chosen):
                ttl = int(chosen.sticky_ttl_seconds or 0)
                if ttl > 0:
                    with _LOCK:
                        _STICKY_AFFINITY[affinity_key] = (chosen.id, time.monotonic() + ttl)
                return chosen
            pool.remove(chosen)

    return None


def record_channel_success(db: Session, channel_id: int) -> None:
    ch = db.get(RelayChannel, channel_id)
    if ch is None:
        return
    if ch.consecutive_failures != 0 or ch.status == "CIRCUIT_OPEN" or ch.cooldown_until is not None:
        ch.consecutive_failures = 0
        ch.status = "ACTIVE"
        ch.cooldown_until = None
        ch.last_error = ""
        db.add(ch)
        db.commit()


def record_channel_failure(
    db: Session,
    channel_id: int,
    *,
    reason: str,
    retry_after_seconds: int | None = None,
) -> bool:
    """Increment failure counter; open circuit breaker after threshold.

    Returns True if the circuit breaker tripped open on this failure.
    """
    ch = db.get(RelayChannel, channel_id)
    if ch is None:
        return False
    ch.consecutive_failures = int(ch.consecutive_failures or 0) + 1
    ch.last_error = (reason or "")[:250]

    # Clear sticky affinity pointing to this unhealthy channel.
    with _LOCK:
        stale_keys = [k for k, (cid, _) in _STICKY_AFFINITY.items() if cid == channel_id]
        for k in stale_keys:
            _STICKY_AFFINITY.pop(k, None)

    tripped = False
    if ch.consecutive_failures >= CIRCUIT_FAILURE_THRESHOLD or retry_after_seconds:
        cooldown = max(15, int(retry_after_seconds or CIRCUIT_COOLDOWN_SECONDS))
        ch.status = "CIRCUIT_OPEN"
        ch.cooldown_until = utcnow() + timedelta(seconds=cooldown)
        tripped = True

    db.add(ch)
    db.commit()

    if tripped:
        send_ops_alert(
            "中转上游渠道触发熔断",
            f"渠道 {ch.name}（{ch.protocol}/{ch.auth_type}）连续失败 {ch.consecutive_failures} 次，已自动熔断 {int(retry_after_seconds or CIRCUIT_COOLDOWN_SECONDS)}s 并切换备用渠道。",
            severity="warning",
            dedup_key=f"relay:cb:{ch.id}",
            cooldown_seconds=300,
            metadata={"channel_id": ch.id, "reason": ch.last_error[:80]},
        )
    return tripped
