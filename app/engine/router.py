"""Multi-tier channel router with group isolation, prefix-hash sticky affinity,
single-flight half-open circuit breaker, Retry-After parsing, and pool ban eviction.
"""

from __future__ import annotations

import random
import uuid
from dataclasses import dataclass
from datetime import timedelta
from decimal import Decimal
from email.utils import parsedate_to_datetime
from math import isfinite
from typing import Any, Iterable, Mapping

from sqlalchemy import case, false, func, or_, select, true, update
from sqlalchemy.orm import Session

from app.alerts import send_ops_alert
from app.config import settings
from app.engine import subscription_accounts, subscription_pool
from app.engine.credentials import (
    CHATGPT_SUBSCRIPTION_AUTH, CHATGPT_SUBSCRIPTION_LIMIT, channel_credential_identity,
    chatgpt_subscription_group, chatgpt_subscription_limit_active, subscription_limit_active,
)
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


def parse_retry_after_seconds(headers: Mapping[str, str] | None, *, max_seconds: int = 3600) -> int | None:
    """Extract upstream cooldown hint from Retry-After or provider ratelimit headers."""
    if not headers:
        return None
    lower = {k.lower(): v for k, v in headers.items()}
    raw = (lower.get("retry-after") or lower.get("x-ratelimit-reset-requests") or "").strip()
    if not raw:
        return None
    if raw.isdigit():
        return max(1, min(max_seconds, int(raw)))
    if raw.endswith("s") and raw[:-1].replace(".", "", 1).isdigit():
        return max(1, min(max_seconds, int(float(raw[:-1]) + 0.99)))
    if raw.endswith("ms") and raw[:-2].replace(".", "", 1).isdigit():
        return max(1, min(max_seconds, int(float(raw[:-2]) / 1000.0 + 0.99)))
    try:
        dt = parsedate_to_datetime(raw)
        delta = int((dt.replace(tzinfo=None) - utcnow()).total_seconds())
        if delta > 0:
            return min(max_seconds, delta)
    except Exception:  # noqa: BLE001
        pass
    return None


_RATELIMIT_RATIO_PAIRS: tuple[tuple[str, str, str], ...] = (
    ("anthropic-ratelimit-requests-remaining", "anthropic-ratelimit-requests-limit", "req"),
    ("anthropic-ratelimit-tokens-remaining", "anthropic-ratelimit-tokens-limit", "tok"),
    ("anthropic-ratelimit-input-tokens-remaining", "anthropic-ratelimit-input-tokens-limit", "in_tok"),
    ("anthropic-ratelimit-output-tokens-remaining", "anthropic-ratelimit-output-tokens-limit", "out_tok"),
    ("x-ratelimit-remaining-requests", "x-ratelimit-limit-requests", "req"),
    ("x-ratelimit-remaining-tokens", "x-ratelimit-limit-tokens", "tok"),
)


def _parse_header_number(raw: str | None) -> float | None:
    if not raw:
        return None
    s = str(raw).strip()
    if not s:
        return None
    try:
        val = float(s)
        return val if isfinite(val) and val >= 0 else None
    except ValueError:
        return None


def record_upstream_ratelimit_headers(channel_id: int, headers: Mapping[str, str] | None) -> float:
    """Parse provider ratelimit remaining/limit headers and update predictive watermark weight."""
    if not headers:
        return state_store.get_channel_watermark(channel_id)[0]
    lower = {k.lower(): v for k, v in headers.items()}
    ratios: list[float] = []
    detail: dict[str, Any] = {}
    for rem_h, lim_h, label in _RATELIMIT_RATIO_PAIRS:
        rem = _parse_header_number(lower.get(rem_h))
        lim = _parse_header_number(lower.get(lim_h))
        if rem is not None and lim is not None and lim > 0:
            ratio = max(0.0, min(1.0, rem / lim))
            ratios.append(ratio)
            detail[f"rem_{label}"] = int(rem)
            detail[f"lim_{label}"] = int(lim)
    if not ratios:
        return state_store.get_channel_watermark(channel_id)[0]

    min_ratio = round(min(ratios), 4)
    detail["min_ratio"] = min_ratio
    if min_ratio <= 0.02:
        factor = 0.05
    elif min_ratio <= 0.10:
        factor = 0.20
    elif min_ratio <= 0.25:
        factor = 0.50
    else:
        factor = 1.0
    state_store.set_channel_watermark(channel_id, factor, ttl_seconds=60, detail=detail)
    return factor


def _channel_within_budget(ch: RelayChannel, today_str: str) -> bool:
    total_lim = Decimal(ch.budget_limit_usd or 0)
    if total_lim > 0 and Decimal(ch.used_budget_usd or 0) >= total_lim:
        return False
    daily_lim = Decimal(ch.daily_budget_usd or 0)
    if daily_lim > 0 and (ch.daily_budget_date or "") == today_str and Decimal(ch.daily_used_usd or 0) >= daily_lim:
        return False
    return True


def recover_elapsed_daily_caps(db: Session, *, today_str: str | None = None) -> int:
    """Re-activate channels paused by yesterday's daily budget cap once UTC midnight passes."""
    day = today_str or utcnow().strftime("%Y-%m-%d")
    stale_cap = (RelayChannel.status == "DAILY_CAP_REACHED") & (RelayChannel.daily_budget_date < day)
    if db.execute(select(RelayChannel.id).where(stale_cap).limit(1)).scalar_one_or_none() is None:
        return 0

    hit_total = (RelayChannel.budget_limit_usd > 0) & (RelayChannel.used_budget_usd >= RelayChannel.budget_limit_usd)
    res = db.execute(
        update(RelayChannel)
        .where(stale_cap)
        .values(
            status=case((hit_total, "QUOTA_EXHAUSTED"), else_="ACTIVE"),
            daily_used_usd=Decimal("0"),
            daily_budget_date=day,
            consecutive_failures=0,
            cooldown_until=None,
            last_error=case((hit_total, "budget_limit_reached"), else_=""),
        )
    )
    db.commit()
    return int(res.rowcount or 0)


@dataclass(frozen=True)
class ChannelBudgetPause:
    channel_id: int
    name: str
    status: str
    used: Decimal
    limit: Decimal
    day: str


def record_channel_spend(db: Session, channel_id: int | None, upstream_cost_usd: Decimal) -> ChannelBudgetPause | None:
    """Update upstream spend inside the caller's usage settlement transaction."""
    if not channel_id:
        return None
    cost = Decimal(upstream_cost_usd or 0).quantize(Decimal("0.000001"))
    if cost <= 0:
        return None

    today_str = utcnow().strftime("%Y-%m-%d")
    next_used = func.round(RelayChannel.used_budget_usd + cost, 6)
    new_day = RelayChannel.daily_budget_date < today_str
    next_daily = case(
        (new_day, cost),
        (RelayChannel.daily_budget_date == today_str, func.round(RelayChannel.daily_used_usd + cost, 6)),
        else_=RelayChannel.daily_used_usd,
    )
    next_day = case((new_day, today_str), else_=RelayChannel.daily_budget_date)
    can_cap = RelayChannel.status.in_(("ACTIVE", "CIRCUIT_OPEN"))
    was_daily_capped = RelayChannel.status == "DAILY_CAP_REACHED"
    reset_daily_cap = was_daily_capped & new_day
    hit_total = (RelayChannel.budget_limit_usd > 0) & (next_used >= RelayChannel.budget_limit_usd)
    hit_daily = (RelayChannel.daily_budget_usd > 0) & (next_daily >= RelayChannel.daily_budget_usd)
    pause_total = (can_cap | was_daily_capped) & hit_total
    pause_daily = (can_cap | reset_daily_cap) & hit_daily

    next_status = case(
        (pause_total, "QUOTA_EXHAUSTED"),
        (pause_daily, "DAILY_CAP_REACHED"),
        (reset_daily_cap, "ACTIVE"),
        else_=RelayChannel.status,
    )
    next_error = case(
        (pause_total, "budget_limit_reached"),
        (pause_daily, f"daily_budget_reached:{today_str}"),
        (reset_daily_cap, ""),
        else_=RelayChannel.last_error,
    )

    row = db.execute(
        update(RelayChannel)
        .where(RelayChannel.id == channel_id)
        .values(
            used_budget_usd=next_used,
            daily_used_usd=next_daily,
            daily_budget_date=next_day,
            status=next_status,
            last_error=next_error,
            consecutive_failures=case((reset_daily_cap, 0), else_=RelayChannel.consecutive_failures),
            cooldown_until=case((reset_daily_cap, None), else_=RelayChannel.cooldown_until),
        )
        .returning(
            RelayChannel.name,
            RelayChannel.status,
            RelayChannel.used_budget_usd,
            RelayChannel.budget_limit_usd,
            RelayChannel.daily_used_usd,
            RelayChannel.daily_budget_usd,
            RelayChannel.daily_budget_date,
        )
    ).one_or_none()
    if row is not None:
        if row.status == "QUOTA_EXHAUSTED":
            return ChannelBudgetPause(channel_id, row.name, row.status, row.used_budget_usd, row.budget_limit_usd, row.daily_budget_date)
        if row.status == "DAILY_CAP_REACHED":
            return ChannelBudgetPause(channel_id, row.name, row.status, row.daily_used_usd, row.daily_budget_usd, row.daily_budget_date)
    return None


def notify_channel_budget_pause(pause: ChannelBudgetPause) -> None:
    state_store.release_probe(pause.channel_id)
    state_store.invalidate_channel_stickies(pause.channel_id)
    cap_label = "总预算" if pause.status == "QUOTA_EXHAUSTED" else "今日预算"
    send_ops_alert(
        "上游渠道预算封顶自动停流",
        f"渠道 {pause.name} {cap_label}已达上限（${pause.used:.4f} / ${pause.limit:.2f}）",
        severity="warning",
        dedup_key=f"relay:budget_cap:{pause.channel_id}:{pause.status}:{pause.day}",
        cooldown_seconds=600,
        metadata={"channel_id": pause.channel_id, "status": pause.status},
    )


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


def _bounded_candidates(
    candidates: list[RelayChannel], pinned: int | None, limit: int,
) -> list[RelayChannel]:
    """Keep the pool small enough to price per request without losing fairness.

    Every candidate costs a watermark read, so a 1000-account pool would cost
    1000 round-trips per request. The best priority tier is always kept whole
    (priority is a routing contract), the rest are sampled, and the caller's
    pinned channel is force-retained so sticky affinity never breaks.
    """
    if limit <= 0 or len(candidates) <= limit:
        return candidates
    best_priority = min(int(ch.priority or 10) for ch in candidates)
    head = [ch for ch in candidates if int(ch.priority or 10) == best_priority]
    for ch in candidates:
        if len(head) >= limit:
            break
        if int(ch.priority or 10) != best_priority:
            head.append(ch)
    if len(head) > limit:
        keep = [ch for ch in head if ch.id == pinned]
        rest = [ch for ch in head if ch.id != pinned]
        head = keep + random.sample(rest, max(0, limit - len(keep)))
    return [ch for ch in candidates if ch in head]


def _effective_sticky_ttl(ch: RelayChannel, sticky_ttl_override: int | None) -> int:
    if sticky_ttl_override is not None:
        return max(0, int(sticky_ttl_override))
    if ch.sticky_ttl_seconds is not None and int(ch.sticky_ttl_seconds) <= 0:
        return 0
    default_ttl = max(30, int(getattr(settings, "sticky_session_ttl_seconds", 600) or 600))
    ch_ttl = int(ch.sticky_ttl_seconds or 0)
    if ch_ttl == 300 or ch_ttl <= 0:
        return default_ttl
    return max(30, ch_ttl)


def _session_sticky_key(
    group_slug: str,
    user_scope: str,
    model: str,
    session_fp: str,
    *,
    managed_provider: subscription_accounts.SubscriptionProvider | None = None,
) -> str:
    eff_group = (group_slug or "default").strip().lower()
    session_tag = f"{managed_provider.key}-plan:{session_fp}" if managed_provider is not None else session_fp
    return state_store.sticky_key(eff_group, user_scope, model, session_tag)


def get_sticky_binding(
    group_slug: str,
    user_scope: str,
    model: str,
    session_fp: str,
    *,
    ttl_seconds: int | None = None,
    managed_provider: subscription_accounts.SubscriptionProvider | None = None,
) -> dict[str, Any] | None:
    skey = _session_sticky_key(group_slug, user_scope, model, session_fp, managed_provider=managed_provider)
    ttl = max(1, int(ttl_seconds or getattr(settings, "sticky_session_ttl_seconds", 600) or 600))
    return state_store.get_and_touch_sticky_binding(skey, ttl)


def repin_session_sticky(
    group_slug: str,
    user_scope: str,
    model: str,
    session_fp: str,
    channel_id: int,
    *,
    ttl_seconds: int | None = None,
    credential_id: str = "",
    account_id: str = "",
    expected_old_channel_id: int | None = None,
    expected_old_credential_id: str | None = None,
    managed_provider: subscription_accounts.SubscriptionProvider | None = None,
) -> bool:
    skey = _session_sticky_key(group_slug, user_scope, model, session_fp, managed_provider=managed_provider)
    ttl = int(ttl_seconds if ttl_seconds is not None else (getattr(settings, "sticky_session_ttl_seconds", 600) or 600))
    if ttl <= 0:
        return False
    return state_store.set_sticky(
        skey,
        channel_id,
        ttl,
        credential_id=credential_id,
        account_id=account_id,
        expected_old_channel_id=expected_old_channel_id,
        expected_old_credential_id=expected_old_credential_id,
    )


def _pick_from_candidates(
    candidates: list[RelayChannel],
    *,
    now_dt,
    skey: str,
    req_id: str,
    sticky_ttl_override: int | None,
    pinned: int | None = None,
    pinned_binding: dict[str, Any] | None = None,
    expected_old_channel_id: int | None = None,
) -> tuple[RelayChannel, str, bool] | None:
    """Try sticky hit first, then priority tiers (ascending) + weighted random.

    Returns ``(channel, slot_id, is_half_open_probe)``.
    """
    active_by_id: dict[int, RelayChannel] = {}
    half_open_candidates: list[RelayChannel] = []
    today_str = now_dt.strftime("%Y-%m-%d")

    for ch in candidates:
        if not _channel_within_budget(ch, today_str):
            continue
        if ch.status == "ACTIVE":
            active_by_id[ch.id] = ch
        elif ch.status == "CIRCUIT_OPEN" and (ch.cooldown_until is None or ch.cooldown_until <= now_dt):
            half_open_candidates.append(ch)
    wm_batch = state_store.get_channel_watermarks_batch(list(active_by_id.keys()))
    watermarks = {cid: wm_batch.get(cid, (1.0, {}))[0] for cid in active_by_id}
    health_scores = state_store.get_channel_health_scores_batch(list(active_by_id.keys()))
    inflights = state_store.count_slots_batch([f"ch:{cid}" for cid in active_by_id])

    # 1. Sticky affinity hit on ACTIVE channel (sliding TTL refresh on hit, with critical watermark spillover).
    if active_by_id:
        sticky_cid = pinned
        if sticky_cid is not None and sticky_cid in active_by_id:
            ch = active_by_id[sticky_cid]
            wm_factor = watermarks[ch.id]
            has_healthier_peer = wm_factor <= 0.05 and any(
                peer.id != ch.id
                and int(peer.priority or 10) <= int(ch.priority or 10)
                and watermarks[peer.id] > 0.20
                for peer in active_by_id.values()
            )
            if not has_healthier_peer:
                eff_ttl = _effective_sticky_ttl(ch, sticky_ttl_override)
                slot_id = acquire_channel_slot(ch, req_id=req_id)
                if slot_id is not None:
                    if eff_ttl > 0:
                        cred_id = str((pinned_binding or {}).get("credential_id") or "")
                        acct_id = str((pinned_binding or {}).get("account_id") or "")
                        if not cred_id:
                            cred_id, acct_id = channel_credential_identity(ch)
                        state_store.set_sticky(skey, ch.id, eff_ttl, credential_id=cred_id, account_id=acct_id)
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
            eligible = active_pool
            if any(watermarks[c.id] > 0.20 for c in active_pool):
                eligible = [c for c in active_pool if watermarks[c.id] > 0.05]
            weights = [
                max(1, int(c.weight or 1))
                * watermarks[c.id]
                * health_scores.get(c.id, 1.0)
                * max(0.15, 1.0 - 0.75 * min(1.0, inflights.get(f"ch:{c.id}", 0) / max(1, int(c.max_concurrency or 10))))
                for c in eligible
            ]
            chosen = random.choices(eligible, weights=weights, k=1)[0]
            slot_id = acquire_channel_slot(chosen, req_id=req_id)
            if slot_id is not None:
                ttl = _effective_sticky_ttl(chosen, sticky_ttl_override)
                if ttl > 0:
                    cred_id, acct_id = channel_credential_identity(chosen)
                    state_store.set_sticky(
                        skey,
                        chosen.id,
                        ttl,
                        credential_id=cred_id,
                        account_id=acct_id,
                        expected_old_channel_id=expected_old_channel_id,
                    )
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


def retain_subscription_affinity(
    group_slug: str, user_scope: str, model: str, channel_id: int, retry_after_seconds: int | None,
    provider_key: str = "openai", session_fp: str = "default",
) -> None:
    """Pin a caller to the same plan account so quota state stays with it."""
    key = state_store.sticky_key(group_slug, user_scope, model, f"{provider_key}-plan:{session_fp}")
    ttl = retry_after_seconds + 300 if retry_after_seconds is not None else 365 * 86400
    state_store.set_sticky(key, channel_id, ttl)


def retain_chatgpt_subscription_affinity(
    group_slug: str, user_scope: str, model: str, channel_id: int, retry_after_seconds: int | None,
    session_fp: str = "default",
) -> None:
    retain_subscription_affinity(
        group_slug, user_scope, model, channel_id, retry_after_seconds, "openai", session_fp,
    )


def record_subscription_limit(
    db: Session, channel_id: int, expected_credentials_enc: str, retry_after_seconds: int | None,
    limit_code: str,
) -> bool:
    """Pause plan usage for this channel without tripping the shared breaker."""
    cooldown = utcnow() + timedelta(seconds=retry_after_seconds) if retry_after_seconds is not None else None
    statement = update(RelayChannel).where(
        RelayChannel.id == channel_id,
        RelayChannel.status.in_(("ACTIVE", "CIRCUIT_OPEN")),
        RelayChannel.credentials_enc == expected_credentials_enc,
    ).values(status="ACTIVE", last_error=limit_code, cooldown_until=cooldown)
    result = db.execute(statement)
    db.commit()
    return bool(result.rowcount)


def record_chatgpt_subscription_limit(
    db: Session, channel_id: int, expected_credentials_enc: str, retry_after_seconds: int | None,
) -> bool:
    return record_subscription_limit(
        db, channel_id, expected_credentials_enc, retry_after_seconds, CHATGPT_SUBSCRIPTION_LIMIT,
    )


def _use_pooled_channels(
    channels: list[RelayChannel], *, group_slug: str,
) -> list[RelayChannel]:
    """Collapse a provider's plan channels to the pool when one exists.

    Pooled channels win over legacy single-account channels for the same
    provider + group: only a pool can absorb a plan 429, and keeping both in the
    candidate list would double-count the same provider's capacity.
    """
    pooled = [ch for ch in channels if ch.auth_type == subscription_pool.SUBSCRIPTION_POOL_AUTH]
    return pooled or channels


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
    managed_provider: subscription_accounts.SubscriptionProvider | None = None,
    managed_bridged: bool = False,
) -> tuple[RelayChannel, str, bool] | None:
    """Select an eligible channel and reserve its concurrency slot.

    Enforces strict group isolation (`group_slug`), falling back ONLY if the
    `RelayGroup` row explicitly defines `fallback_group`. A managed provider
    pins the pool to its own auth type and never falls back.
    """
    excluded = set(exclude_ids)
    now_dt = utcnow()
    today_str = now_dt.strftime("%Y-%m-%d")
    eff_group = (group_slug or "default").strip().lower()
    if managed_provider is not None and (
        eff_group != subscription_accounts.configured_group(managed_provider)
        or protocol != managed_provider.protocol
    ):
        return None
    scope_id = user_scope or f"k{api_key_id}"
    rid = req_id or uuid.uuid4().hex[:16]

    # A managed provider owns its group, but pooled plan channels (`subscription_pool`)
    # may sit beside single-account channels there: the pool is the scalable form and
    # `managed` still decides the wire shape for both. Outside a subscription group a
    # pool channel has no shape to translate to, so it stays out of generic selection.
    pool_enabled = bool(getattr(settings, "subscription_pool_enabled", False))
    pool_auth = subscription_pool.SUBSCRIPTION_POOL_AUTH
    if managed_provider is not None:
        allowed_auth = [managed_provider.auth_type] + ([pool_auth] if pool_enabled else [])
        auth_filter = RelayChannel.auth_type.in_(allowed_auth) & (RelayChannel.group_slug == eff_group)
    else:
        excluded_auth = set(subscription_accounts.SUBSCRIPTION_AUTH_TYPES) | {pool_auth}
        auth_filter = RelayChannel.auth_type.notin_(excluded_auth)
    rows = (
        db.query(RelayChannel)
        .filter(
            RelayChannel.protocol == protocol,
            auth_filter,
            RelayChannel.status.in_(["ACTIVE", "CIRCUIT_OPEN", "DAILY_CAP_REACHED"]),
        )
        .all()
    )
    if any(ch.status == "DAILY_CAP_REACHED" and (ch.daily_budget_date or "") < today_str for ch in rows):
        recover_elapsed_daily_caps(db, today_str=today_str)
        rows = (
            db.query(RelayChannel)
            .filter(
                RelayChannel.protocol == protocol,
                auth_filter,
                RelayChannel.status.in_(["ACTIVE", "CIRCUIT_OPEN"]),
            )
            .all()
        )
    else:
        rows = [ch for ch in rows if ch.status != "DAILY_CAP_REACHED"]
    # A bridged caller arrives on a path the plan channel does not advertise;
    # its own registered paths are what matters there.
    check_path = path and not managed_bridged
    model_ok = [
        ch for ch in rows
        if ch.id not in excluded and _model_supported(ch, model) and (not check_path or _channel_allows_path(ch, path))
    ]
    if not model_ok:
        return None
    if managed_provider is not None:
        model_ok = _use_pooled_channels(model_ok, group_slug=eff_group)

    # Keep the caller's session fingerprint *inside* the managed namespace, so
    # concurrent conversations spread over accounts instead of collapsing onto
    # one, while plan sticks stay distinguishable from API-key sticks.
    skey = _session_sticky_key(eff_group, scope_id, model, session_fp, managed_provider=managed_provider)
    primary_candidates = [ch for ch in model_ok if _channel_allows_group(ch, eff_group)]
    default_sticky_ttl = max(1, int(sticky_ttl_override or getattr(settings, "sticky_session_ttl_seconds", 600) or 600))
    pinned_binding = state_store.get_and_touch_sticky_binding(skey, default_sticky_ttl)
    pinned = int(pinned_binding["channel_id"]) if pinned_binding is not None else None
    if managed_provider is not None and pinned is not None:
        for ch in primary_candidates:
            if ch.id == pinned and subscription_limit_active(ch):
                return ch, "", False
    # Anti-herd CAS: if we are failing over from an excluded channel, only overwrite
    # the sticky slot if it still points to that failed channel.
    expected_old_cid = next(iter(excluded)) if len(excluded) == 1 else (pinned if pinned in excluded else None)
    window = _bounded_candidates(primary_candidates, pinned, int(settings.selection_candidate_limit or 0))
    picked = _pick_from_candidates(
        window,
        now_dt=now_dt,
        skey=skey,
        req_id=rid,
        sticky_ttl_override=sticky_ttl_override,
        pinned=pinned,
        pinned_binding=pinned_binding,
        expected_old_channel_id=expected_old_cid,
    )
    if picked is not None or managed_provider is not None:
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
            expected_old_channel_id=expected_old_cid,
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


def record_channel_success(
    db: Session,
    channel_id: int,
    *,
    was_probe: bool = False,
    ttft_ms: float | None = None,
) -> None:
    if was_probe:
        state_store.release_probe(channel_id)
    state_store.record_channel_telemetry(channel_id, ttft_ms=ttft_ms, ok=True)
    channel = db.get(RelayChannel, channel_id)
    if channel is None or (
        channel.status == "ACTIVE" and channel.consecutive_failures == 0 and channel.cooldown_until is None
    ):
        return
    provider = subscription_accounts.provider_for_auth(channel.auth_type)
    keep_pause = (
        RelayChannel.last_error.in_(provider.limit_error_codes)
        if provider is not None and provider.limit_error_codes else false()
    )
    db.execute(update(RelayChannel).where(
        RelayChannel.id == channel_id,
        RelayChannel.status.in_(("ACTIVE", "CIRCUIT_OPEN")),
        or_(provider is None, keep_pause, RelayChannel.cooldown_until.is_(None), RelayChannel.cooldown_until <= utcnow()),
        or_(RelayChannel.consecutive_failures != 0, RelayChannel.status == "CIRCUIT_OPEN", RelayChannel.cooldown_until.is_not(None)),
    ).values(consecutive_failures=0, status="ACTIVE", cooldown_until=None, last_error=""))
    db.commit()


def evict_dead_pool_channel(
    db: Session, channel_id: int, *, status: str = "DISABLED_BANNED", reason: str = "",
    expected_credentials_enc: str | None = None,
) -> None:
    """Immediately evict an expired/banned reverse-proxy or account-pool channel."""
    state_store.release_probe(channel_id)
    last_error = (reason or status)[:250]
    stmt = update(RelayChannel).where(
        RelayChannel.id == channel_id, RelayChannel.status.in_(("ACTIVE", "CIRCUIT_OPEN")),
    )
    if expected_credentials_enc is not None:
        stmt = stmt.where(RelayChannel.credentials_enc == expected_credentials_enc)
    ch = db.execute(stmt.values(status=status, last_error=last_error).returning(
        RelayChannel.name, RelayChannel.protocol, RelayChannel.auth_type,
    )).one_or_none()
    db.commit()
    if ch is None:
        return
    state_store.invalidate_channel_stickies(channel_id)
    send_ops_alert(
        "逆向/号池渠道异常已自动剔除",
        f"渠道 {ch.name}（{ch.protocol}/{ch.auth_type}）凭证异常（{last_error}），状态已更新为 {status}。",
        severity="error",
        dedup_key=f"relay:evict:{channel_id}",
        cooldown_seconds=600,
        metadata={"channel_id": channel_id, "status": status, "reason": last_error[:100]},
    )


def record_channel_failure(
    db: Session,
    channel_id: int,
    *,
    reason: str,
    retry_after_seconds: int | None = None,
    was_probe: bool = False,
) -> bool:
    """Increment failure counter; open circuit breaker with capped exponential backoff + jitter."""
    if was_probe:
        state_store.release_probe(channel_id)
    state_store.record_channel_telemetry(channel_id, ok=False)
    threshold = max(1, int(settings.circuit_failure_threshold or 3))
    default_cd = max(10, int(settings.circuit_cooldown_seconds or 60))
    cur_ch = db.get(RelayChannel, channel_id)
    cur_failures = int(cur_ch.consecutive_failures or 0) if cur_ch is not None else 0
    next_failure_count = RelayChannel.consecutive_failures + 1
    force_open = bool(was_probe or retry_after_seconds)
    should_open = true() if force_open else next_failure_count >= threshold
    # Capped exponential backoff (1x -> 2x -> 4x -> 8x, max 600s) + +/-15% jitter
    if retry_after_seconds:
        base_cd = float(retry_after_seconds) * random.uniform(1.0, 1.15)
    else:
        over = max(0, (cur_failures + 1) - threshold)
        backoff_mult = min(8.0, float(2 ** min(over, 3)))
        probe_mult = 2.0 if was_probe else 1.0
        base_cd = float(default_cd) * backoff_mult * probe_mult * random.uniform(0.85, 1.15)
    cooldown = min(600, max(10, int(round(base_cd))))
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
