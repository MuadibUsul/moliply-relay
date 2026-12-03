"""Read-only status for the default pool and models in the public catalog."""

from __future__ import annotations

import time
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, tuple_
from sqlalchemy.orm import Session, load_only

from app.engine import pricing
from app.engine.router import _channel_allows_group, _channel_allows_path, _model_supported
from app.models import RelayChannel, RelayGroup, RelayUsageLog, utcnow

_STATUS_CACHE_TTL = 15.0
_cached_at = 0.0
_cached_payload: dict[str, Any] | None = None

_PROTOCOLS = ("anthropic", "openai", "gemini")


@dataclass
class _Observations:
    total: int = 0
    successes: int = 0
    ttfts: list[int] = field(default_factory=list)


def invalidate_status_cache() -> None:
    global _cached_at, _cached_payload
    _cached_at = 0.0
    _cached_payload = None


def _model_paths(protocol: str, model: str) -> tuple[str, ...]:
    if protocol == "anthropic":
        return ("/v1/messages",)
    if protocol == "gemini":
        return tuple(f"/v1beta/models/{model}:{action}" for action in ("generateContent", "streamGenerateContent"))
    if model.startswith("text-embedding-"):
        return ("/v1/embeddings",)
    return ("/v1/chat/completions", "/v1/responses")


def _availability(successes: int, total: int) -> float | None:
    return round(100.0 * successes / total, 2) if total else None


def _model_status(channels: list[RelayChannel], stats: _Observations, now: datetime) -> str:
    if not channels:
        return "unconfigured"
    if stats.total >= 5 and stats.successes / stats.total < 0.7:
        return "outage"
    if not any(ch.status == "ACTIVE" for ch in channels):
        can_probe = any(ch.status == "CIRCUIT_OPEN" and (ch.cooldown_until is None or ch.cooldown_until <= now) for ch in channels)
        return "degraded" if can_probe else "outage"
    if not stats.total:
        return "no_data"
    return "degraded" if stats.successes / stats.total < 0.95 else "operational"


def _rollup(statuses: list[str]) -> str:
    configured = set(statuses) - {"unconfigured"}
    if not configured:
        return "unconfigured"
    if configured == {"outage"}:
        return "outage"
    if configured & {"outage", "degraded"}:
        return "degraded"
    return "operational" if "operational" in configured else "no_data"


def _load_observations(
    db: Session, routes: Mapping[tuple[str, str], list[RelayChannel]], since: datetime,
) -> dict[tuple[str, str], _Observations]:
    stats: defaultdict[tuple[str, str], _Observations] = defaultdict(_Observations)
    channel_ids = {key: {ch.id for ch in channels} for key, channels in routes.items() if channels}
    if not channel_ids:
        return stats

    log = RelayUsageLog
    model = func.lower(func.trim(log.model))
    rows = db.query(log.protocol, model, log.channel_id, log.status_code, log.ttft_ms, log.error_code, log.billing_source).filter(
        log.created_at >= since,
        log.group_slug == "default",
        log.billing_source != "user_byok",
        tuple_(log.protocol, model).in_(list(channel_ids)),
    ).yield_per(1000)
    for protocol, model_id, channel_id, code, ttft, error, source in rows:
        key = (protocol, model_id)
        if channel_id not in channel_ids[key] and not (channel_id is None and error == "upstream_error"):
            continue
        observed = stats[key]
        observed.total += 1
        if 200 <= code < 300 and not error and source != "stream_abort_estimated":
            observed.successes += 1
            if ttft > 0:
                observed.ttfts.append(ttft)
    return stats


def build_public_status(
    db: Session, *, force_refresh: bool = False, model_providers: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    global _cached_at, _cached_payload
    now_mono = time.monotonic()
    if not force_refresh and _cached_payload is not None and now_mono - _cached_at < _STATUS_CACHE_TTL:
        return _cached_payload

    now = utcnow()
    default_group = db.get(RelayGroup, "default")
    groups = ["default"]
    if default_group and default_group.fallback_group:
        groups.append(default_group.fallback_group)
    channels_by_protocol: defaultdict[str, list[RelayChannel]] = defaultdict(list)
    channels = db.query(RelayChannel).options(load_only(
        RelayChannel.protocol, RelayChannel.models_json, RelayChannel.request_paths_json,
        RelayChannel.group_slug, RelayChannel.allowed_groups_json, RelayChannel.status, RelayChannel.cooldown_until,
    )).all()
    for ch in channels:
        if any(_channel_allows_group(ch, group) for group in groups):
            channels_by_protocol[ch.protocol].append(ch)

    # Pricing exposes the explicit public IDs. Channel patterns and remapped IDs can be private.
    routes: dict[tuple[str, str], list[RelayChannel]] = {}
    for spec in pricing._load_prices(db):
        model, protocol = spec.model_pattern, spec.protocol
        if protocol in _PROTOCOLS and "*" not in model:
            paths = _model_paths(protocol, model)
            routes[(protocol, model)] = [
                ch for ch in channels_by_protocol[protocol]
                if _model_supported(ch, model) and any(_channel_allows_path(ch, path) for path in paths)
            ]

    stats = _load_observations(db, routes, now - timedelta(hours=24))
    model_entries: list[dict[str, Any]] = []
    statuses: defaultdict[str, list[str]] = defaultdict(list)
    providers = model_providers or {}
    for (protocol, model), channels in sorted(routes.items()):
        observed = stats.get((protocol, model), _Observations())
        ttfts = sorted(observed.ttfts)
        status = _model_status(channels, observed, now)
        statuses[protocol].append(status)
        model_entries.append({
            "model": model,
            "provider": providers.get(model),
            "protocol": protocol,
            "status": status,
            "availability_24h_pct": _availability(observed.successes, observed.total),
            "avg_ttft_ms": sum(ttfts) // len(ttfts) if ttfts else None,
            "p95_ttft_ms": ttfts[round(0.95 * (len(ttfts) - 1))] if ttfts else None,
            "requests_24h": observed.total,
        })

    protocol_statuses = {protocol: _rollup(statuses[protocol]) for protocol in _PROTOCOLS}
    payload = {
        "service": "MOLIPLY AI API Gateway",
        "overall_status": _rollup(list(protocol_statuses.values())),
        "uptime_24h_pct": _availability(sum(o.successes for o in stats.values()), sum(o.total for o in stats.values())),
        "updated_at": now.isoformat() + "Z",
        "protocols": protocol_statuses,
        "models": model_entries,
    }
    _cached_payload = payload
    _cached_at = now_mono
    return payload
