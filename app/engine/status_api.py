"""Module 4: Lightweight, sanitized, read-only public health status API.

Designed for direct integration with Uptime Kuma (`$.overall_status == "operational"`)
and public status pages. Cached in-memory for 15 seconds and strictly stripped of
internal channel names, upstream URLs, credentials, and financial figures.
"""

from __future__ import annotations

import time
from datetime import timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.models import RelayChannel, RelayUsageLog, utcnow

_STATUS_CACHE_TTL = 15.0
_cached_at = 0.0
_cached_payload: dict[str, Any] | None = None

CORE_MONITORED_MODELS: tuple[tuple[str, str, str], ...] = (
    ("claude-opus-5-5", "Anthropic", "anthropic"),
    ("claude-sonnet-5-5", "Anthropic", "anthropic"),
    ("claude-haiku-5-5", "Anthropic", "anthropic"),
    ("gpt-6.2-astra", "OpenAI", "openai"),
    ("gpt-6.2-sol", "OpenAI", "openai"),
    ("gemini-4-carbon", "Google", "gemini"),
    ("gemini-3.8-flash", "Google", "gemini"),
    ("deepseek-v4-pro", "DeepSeek", "openai"),
    ("grok-4.7", "xAI", "openai"),
)


def invalidate_status_cache() -> None:
    global _cached_at, _cached_payload
    _cached_at = 0.0
    _cached_payload = None


def _percentile(sorted_vals: list[int], pct: float) -> int:
    if not sorted_vals:
        return 0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return int(sorted_vals[idx])


def build_public_status(db: Session, *, force_refresh: bool = False) -> dict[str, Any]:
    global _cached_at, _cached_payload
    now_mono = time.monotonic()
    if not force_refresh and _cached_payload is not None and (now_mono - _cached_at) < _STATUS_CACHE_TTL:
        return _cached_payload

    now_dt = utcnow()
    since_24h = now_dt - timedelta(hours=24)

    channels = db.query(RelayChannel.protocol, RelayChannel.status).all()
    active_by_proto: dict[str, int] = {"anthropic": 0, "openai": 0, "gemini": 0}
    total_by_proto: dict[str, int] = {"anthropic": 0, "openai": 0, "gemini": 0}
    for proto, st in channels:
        total_by_proto[proto] = total_by_proto.get(proto, 0) + 1
        if st == "ACTIVE":
            active_by_proto[proto] = active_by_proto.get(proto, 0) + 1

    logs = (
        db.query(RelayUsageLog.model, RelayUsageLog.protocol, RelayUsageLog.status_code, RelayUsageLog.ttft_ms)
        .filter(RelayUsageLog.created_at >= since_24h)
        .limit(10000)
        .all()
    )

    stats_by_model: dict[str, dict[str, Any]] = {}
    total_reqs = 0
    total_ok = 0

    for model, proto, sc, ttft in logs:
        m = (model or "").strip().lower()
        bucket = stats_by_model.setdefault(m, {"total": 0, "ok": 0, "ttfts": []})
        bucket["total"] += 1
        total_reqs += 1
        if int(sc or 200) < 500 and int(sc or 200) != 429:
            bucket["ok"] += 1
            total_ok += 1
            if ttft and int(ttft) > 0:
                bucket["ttfts"].append(int(ttft))

    model_entries: list[dict[str, Any]] = []
    degraded_models = 0
    for m_id, provider, proto in CORE_MONITORED_MODELS:
        b = stats_by_model.get(m_id, {"total": 0, "ok": 0, "ttfts": []})
        tot = b["total"]
        ttfts = sorted(b["ttfts"])
        avail_pct = round((b["ok"] / tot) * 100.0, 2) if tot > 0 else 100.0
        avg_ttft = int(sum(ttfts) / len(ttfts)) if ttfts else 0
        p95_ttft = _percentile(ttfts, 95.0) if ttfts else 0

        proto_has_cfg = total_by_proto.get(proto, 0) > 0
        proto_healthy = (active_by_proto.get(proto, 0) > 0) or (not proto_has_cfg)

        if not proto_healthy or (tot >= 5 and avail_pct < 70.0):
            m_status = "outage"
            degraded_models += 1
        elif tot >= 3 and avail_pct < 95.0:
            m_status = "degraded"
            degraded_models += 1
        else:
            m_status = "operational"

        model_entries.append(
            {
                "model": m_id,
                "provider": provider,
                "protocol": proto,
                "status": m_status,
                "availability_24h_pct": avail_pct,
                "avg_ttft_ms": avg_ttft,
                "p95_ttft_ms": p95_ttft,
                "requests_24h": tot,
            }
        )

    uptime_24h = round((total_ok / total_reqs) * 100.0, 2) if total_reqs > 0 else 100.0
    total_cfg = sum(total_by_proto.values())
    total_act = sum(active_by_proto.values())

    if total_cfg > 0 and total_act == 0:
        overall = "outage"
    elif degraded_models > 0 or (total_reqs >= 10 and uptime_24h < 95.0):
        overall = "degraded"
    else:
        overall = "operational"

    payload = {
        "service": "MOLIPLY AI API Gateway",
        "overall_status": overall,
        "uptime_24h_pct": uptime_24h,
        "updated_at": now_dt.isoformat() + "Z",
        "protocols": {
            p: ("operational" if (active_by_proto.get(p, 0) > 0 or total_by_proto.get(p, 0) == 0) else "degraded")
            for p in ("anthropic", "openai", "gemini")
        },
        "models": model_entries,
    }
    _cached_payload = payload
    _cached_at = now_mono
    return payload
