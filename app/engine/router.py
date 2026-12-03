"""Multi-tier channel router with group isolation, prefix-hash sticky affinity,
single-flight half-open circuit breaker, Retry-After parsing, and pool ban eviction.
"""

from __future__ import annotations

import random
import uuid
from datetime import timedelta
from email.utils import parsedate_to_datetime
from typing import Iterable, Mapping

from sqlalchemy import case, or_, true, update
from sqlalchemy.orm import Session

from app.alerts import send_ops_alert
from app.config import settings
from app.engine.state_store import state_store
from app.models import RelayChannel, RelayGroup, utcnow


CHANNEL_REQUEST_PATHS = {
    "anthropic": ("/v1/messages", "/v1/messages/count_tokens"),
    "openai": ("/v1/chat/completions", "/v1/responses", "/v1/embeddings"),
    "gemini": ("/v1beta/models/*",),
}


def reset_router_state() -> None:
    """Clear router state across Redis/in-memory stores (for tests)."""
    state_store.reset_all()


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


def _channel_allows_group(channel: RelayChannel, group_slug: str) -> bool:
    target = (group_slug or "default").strip().lower()
    ch_grp = (channel.group_slug or "default").strip().lower()
    if ch_grp == target:
        return True
    allowed = channel.allowed_groups_json
    if isinstance(allowed, list) and allowed:
        norm = {str(g).strip().lower() for g in allowed if g}
        return "*" in norm or target in norm
    return False


def _channel_allows_path(channel: RelayChannel, path: str) -> bool:
    configured = channel.request_paths_json
    return not configured or any(
        path.startswith(pattern[:-1]) if pattern.endswith("*") else path == pattern
        for pattern in configured
    )


def parse_retry_after_seconds(headers: Mapping[str, str] | None) -> int | None:
    """Extract upstream cooldown hint from Retry-After or provider ratelimit headers."""
    if not headers:
        return None
    lower = {k.lower(): v for k, v in headers.items()}
    raw = (lower.get("retry-after") or lower.get("x-ratelimit-reset-requests") or "").strip()
    if not raw:
        return None
    if raw.isdigit():
        return max(1, min(3600, int(raw)))
    if raw.endswith("s") and raw[:-1].replace(".", "", 1).isdigit():
        return max(1, min(3600, int(float(raw[:-1]) + 0.99)))
    if raw.endswith("ms") and raw[:-2].replace(".", "", 1).isdigit():
        return max(1, min(3600, int(float(raw[:-2]) / 1000.0 + 0.99)))
    try:
        dt = parsedate_to_datetime(raw)
        delta = int((dt.replace(tzinfo=None) - utcnow()).total_seconds())
        if delta > 0:
            return min(3600, delta)
    except Exception:  # noqa: BLE001
        pass
    return None


def acquire_channel_slot(channel: RelayChannel, req_id: str | None = None) -> str | None:
    """Reserve an in-flight concurrency lease + RPM token for a channel.

    Returns the lease ``slot_id`` if acquired, else ``None``.
    """
    slot_id = req_id or uuid.uuid4().hex[:16]
    max_conc = max(1, int(channel.max_concurrency or 10))
    rpm = int(channel.rpm_limit or 0)
    if rpm > 0:
        rpm_ok, _ = state_store.check_rpm("ch", channel.id, rpm)
        if not rpm_ok:
            return None
    if not state_store.acquire_slot(f"ch:{channel.id}", slot_id, max_conc, lease_seconds=330):
        return None
    return slot_id


def release_channel_slot(channel_id: int, slot_id: str | None = None) -> None:
    if slot_id:
        state_store.release_slot(f"ch:{channel_id}", slot_id)


def channel_inflight_count(channel_id: int) -> int:
    return state_store.count_slots(f"ch:{channel_id}")


def _pick_from_candidates(
    candidates: list[RelayChannel],
    *,
    now_dt,
    skey: str,
    req_id: str,
    sticky_ttl_override: int | None,
) -> tuple[RelayChannel, str, bool] | None:
    """Try sticky hit first, then priority tiers (ascending) + weighted random.

    Returns ``(channel, slot_id, is_half_open_probe)``.
    """
    active_by_id: dict[int, RelayChannel] = {}
    half_open_candidates: list[RelayChannel] = []

    for ch in candidates:
        if ch.status == "ACTIVE":
            active_by_id[ch.id] = ch
        elif ch.status == "CIRCUIT_OPEN" and (ch.cooldown_until is None or ch.cooldown_until <= now_dt):
            half_open_candidates.append(ch)

    # 1. Sticky affinity hit on ACTIVE channel (sliding TTL refresh on hit).
    if active_by_id:
        sticky_cid = state_store.get_and_touch_sticky(skey, sticky_ttl_override or 300)
        if sticky_cid is not None and sticky_cid in active_by_id:
            ch = active_by_id[sticky_cid]
            eff_ttl = sticky_ttl_override or max(30, int(ch.sticky_ttl_seconds or 300))
            slot_id = acquire_channel_slot(ch, req_id=req_id)
            if slot_id is not None:
                state_store.set_sticky(skey, ch.id, eff_ttl)
                return ch, slot_id, False

    # 2. Priority tiers among ACTIVE channels first, then HALF_OPEN single-flight probes.
    tiers: dict[int, list[tuple[RelayChannel, bool]]] = {}
    for ch in active_by_id.values():
        tiers.setdefault(int(ch.priority or 10), []).append((ch, False))
    for ch in half_open_candidates:
        # Place half-open probes after active channels of the same tier unless it's the sole high-priority tier.
        tiers.setdefault(int(ch.priority or 10), []).append((ch, True))

    for prio in sorted(tiers.keys()):
        # Prefer ACTIVE channels in this priority tier before probing HALF_OPEN ones.
        active_pool = [c for c, is_probe in tiers[prio] if not is_probe]
        while active_pool:
            weights = [max(1, int(c.weight or 1)) for c in active_pool]
            chosen = random.choices(active_pool, weights=weights, k=1)[0]
            slot_id = acquire_channel_slot(chosen, req_id=req_id)
            if slot_id is not None:
                ttl = sticky_ttl_override if sticky_ttl_override is not None else int(chosen.sticky_ttl_seconds or 0)
                if ttl > 0:
                    state_store.set_sticky(skey, chosen.id, ttl)
                return chosen, slot_id, False
            active_pool.remove(chosen)

        probe_pool = [c for c, is_probe in tiers[prio] if is_probe]
        for probe_ch in probe_pool:
            # Single-flight lock prevents half-open thundering herd!
            if not state_store.try_acquire_probe(probe_ch.id, ttl_seconds=20):
                continue
            slot_id = acquire_channel_slot(probe_ch, req_id=req_id)
            if slot_id is not None:
                return probe_ch, slot_id, True
            state_store.release_probe(probe_ch.id)

    return None


def select_channel_with_slot(
    db: Session,
    *,
    protocol: str,
    model: str,
    api_key_id: int,
    path: str = "",
    user_scope: str = "",
    group_slug: str = "default",
    session_fp: str = "default",
    req_id: str = "",
    sticky_ttl_override: int | None = None,
    exclude_ids: Iterable[int] = (),
) -> tuple[RelayChannel, str, bool] | None:
    """Select an eligible channel and reserve its concurrency slot.

    Enforces strict group isolation (`group_slug`), falling back ONLY if the
    `RelayGroup` row explicitly defines `fallback_group`.
    """
    excluded = set(exclude_ids)
    now_dt = utcnow()
    eff_group = (group_slug or "default").strip().lower()
    scope_id = user_scope or f"k{api_key_id}"
    rid = req_id or uuid.uuid4().hex[:16]

    rows = (
        db.query(RelayChannel)
        .filter(
            RelayChannel.protocol == protocol,
            RelayChannel.status.in_(["ACTIVE", "CIRCUIT_OPEN"]),
        )
        .all()
    )
    model_ok = [
        ch for ch in rows
        if ch.id not in excluded and _model_supported(ch, model) and (not path or _channel_allows_path(ch, path))
    ]
    if not model_ok:
        return None

    skey = state_store.sticky_key(eff_group, scope_id, model, session_fp)
    primary_candidates = [ch for ch in model_ok if _channel_allows_group(ch, eff_group)]
    picked = _pick_from_candidates(
        primary_candidates,
        now_dt=now_dt,
        skey=skey,
        req_id=rid,
        sticky_ttl_override=sticky_ttl_override,
    )
    if picked is not None:
        return picked

    # Optional explicit group fallback (e.g. enterprise -> official-high-stability).
    grp_row = db.get(RelayGroup, eff_group)
    if grp_row and grp_row.fallback_group:
        fb = grp_row.fallback_group.strip().lower()
        fb_candidates = [ch for ch in model_ok if _channel_allows_group(ch, fb)]
        return _pick_from_candidates(
            fb_candidates,
            now_dt=now_dt,
            skey=skey,
            req_id=rid,
            sticky_ttl_override=sticky_ttl_override,
        )

    return None


def select_channel(
    db: Session,
    *,
    protocol: str,
    model: str,
    api_key_id: int,
    exclude_ids: Iterable[int] = (),
    group_slug: str = "default",
    session_fp: str = "default",
) -> RelayChannel | None:
    """Backward-compatible wrapper returning the selected ``RelayChannel``."""
    res = select_channel_with_slot(
        db,
        protocol=protocol,
        model=model,
        api_key_id=api_key_id,
        group_slug=group_slug,
        session_fp=session_fp,
        exclude_ids=exclude_ids,
    )
    return res[0] if res else None


def record_channel_success(db: Session, channel_id: int, *, was_probe: bool = False) -> None:
    if was_probe:
        state_store.release_probe(channel_id)
    channel = db.get(RelayChannel, channel_id)
    if channel is None or (
        channel.status == "ACTIVE" and channel.consecutive_failures == 0 and channel.cooldown_until is None
    ):
        return
    db.execute(update(RelayChannel).where(
        RelayChannel.id == channel_id,
        RelayChannel.status.in_(("ACTIVE", "CIRCUIT_OPEN")),
        or_(RelayChannel.consecutive_failures != 0, RelayChannel.status == "CIRCUIT_OPEN", RelayChannel.cooldown_until.is_not(None)),
    ).values(consecutive_failures=0, status="ACTIVE", cooldown_until=None, last_error=""))
    db.commit()


def evict_dead_pool_channel(db: Session, channel_id: int, *, status: str = "DISABLED_BANNED", reason: str = "") -> None:
    """Immediately evict an expired/banned reverse-proxy or account-pool channel."""
    state_store.release_probe(channel_id)
    state_store.invalidate_channel_stickies(channel_id)
    ch = db.get(RelayChannel, channel_id)
    if ch is None:
        return
    ch.status = status
    ch.last_error = (reason or status)[:250]
    db.add(ch)
    db.commit()
    send_ops_alert(
        "逆向/号池渠道异常已自动剔除",
        f"渠道 {ch.name}（{ch.protocol}/{ch.auth_type}）触发凭证失效或封禁（{ch.last_error}），已自动标记为 {status} 并切流至健康备用渠道。",
        severity="error",
        dedup_key=f"relay:evict:{ch.id}",
        cooldown_seconds=600,
        metadata={"channel_id": ch.id, "status": status, "reason": ch.last_error[:100]},
    )


def record_channel_failure(
    db: Session,
    channel_id: int,
    *,
    reason: str,
    retry_after_seconds: int | None = None,
    was_probe: bool = False,
) -> bool:
    """Increment failure counter; open circuit breaker after threshold (or immediately if half-open probe fails)."""
    if was_probe:
        state_store.release_probe(channel_id)
    threshold = max(1, int(settings.circuit_failure_threshold or 3))
    default_cd = max(10, int(settings.circuit_cooldown_seconds or 60))
    next_failure_count = RelayChannel.consecutive_failures + 1
    force_open = bool(was_probe or retry_after_seconds)
    should_open = true() if force_open else next_failure_count >= threshold
    cooldown = min(600, max(10, int(retry_after_seconds or (default_cd * (2 if was_probe else 1)))))
    last_error = (reason or "")[:250]
    row = db.execute(update(RelayChannel).where(
        RelayChannel.id == channel_id, RelayChannel.status.in_(("ACTIVE", "CIRCUIT_OPEN")),
    ).values(
        consecutive_failures=next_failure_count,
        last_error=last_error,
        status=case((should_open, "CIRCUIT_OPEN"), else_=RelayChannel.status),
        cooldown_until=case((should_open, utcnow() + timedelta(seconds=cooldown)), else_=RelayChannel.cooldown_until),
    ).returning(RelayChannel.name, RelayChannel.protocol, RelayChannel.auth_type, RelayChannel.consecutive_failures)).one_or_none()
    db.commit()
    if row is None:
        return False
    state_store.invalidate_channel_stickies(channel_id)
    tripped = force_open or row.consecutive_failures >= threshold

    if tripped:
        send_ops_alert(
            "中转上游渠道触发自动熔断",
            f"渠道 {row.name}（{row.protocol}/{row.auth_type}）失败 {row.consecutive_failures} 次（{last_error[:60]}），已熔断冷却并无感切换至备用通道。",
            severity="warning",
            dedup_key=f"relay:cb:{channel_id}",
            cooldown_seconds=300,
            metadata={"channel_id": channel_id, "reason": last_error[:80]},
        )
    return tripped
