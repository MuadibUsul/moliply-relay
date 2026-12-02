"""Active background health patrol for reverse/account-pool channels & orphan lease reaper.

Periodically inspects:
  1. `oauth_token` & `cce_pool` subscription channels (proactive token refresh +
     lightweight model/auth probe; auto-evicts dead/banned accounts as `DISABLED_BANNED` / `AUTH_EXPIRED`)
  2. `CIRCUIT_OPEN` channels whose cooldown has elapsed (auto-recovers healthy channels to `ACTIVE`)
  3. Expired stream pre-authorization leases (`state_store.pop_expired_leases()`) so crashed
     workers never strand `reserved_usd` on customer API keys.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

import httpx
from sqlalchemy.orm import sessionmaker

from app.alerts import send_ops_alert
from app.config import settings
from app.engine import accounting, adapters, credentials, reconcile, router as ch_router
from app.engine.state_store import state_store
from app.models import RelayChannel, utcnow

logger = logging.getLogger(__name__)


async def probe_single_channel(session_factory: sessionmaker, channel_id: int) -> dict[str, Any]:
    """Probe a single upstream channel and update its health state."""
    with session_factory() as db:
        ch = db.get(RelayChannel, channel_id)
        if ch is None:
            return {"channel_id": channel_id, "ok": False, "detail": "not_found"}

        t0 = time.monotonic()
        try:
            cred = await credentials.resolve_channel_credential(db, ch)
        except credentials.CredentialError as exc:
            ch.last_checked_at = utcnow()
            db.add(ch)
            db.commit()
            return {"channel_id": channel_id, "name": ch.name, "ok": False, "status": ch.status, "detail": str(exc)[:160]}

        probe_path = "/v1/models" if ch.protocol in {"openai", "anthropic"} else "/v1beta/models"
        b = ch.base_url.rstrip("/")
        if b.endswith("/v1") and probe_path.startswith("/v1/"):
            url = b + probe_path[3:]
        elif b.endswith("/v1beta") and probe_path.startswith("/v1beta/"):
            url = b + probe_path[7:]
        else:
            url = b + probe_path

        headers = adapters.build_upstream_headers({"Accept": "application/json"}, cred)
        if ch.protocol == "anthropic":
            headers.setdefault("anthropic-version", "2023-06-01")

        try:
            async with httpx.AsyncClient(proxy=cred.proxy_url, timeout=10.0) as client:
                resp = await client.get(url, headers=headers)
            latency_ms = int((time.monotonic() - t0) * 1000)
            ch.last_checked_at = utcnow()

            if resp.status_code < 400:
                was_unhealthy = ch.status != "ACTIVE"
                ch.status = "ACTIVE"
                ch.consecutive_failures = 0
                ch.cooldown_until = None
                ch.last_error = ""
                db.add(ch)
                db.commit()
                if was_unhealthy:
                    send_ops_alert(
                        "中转上游渠道巡检自愈恢复",
                        f"渠道 {ch.name} 主动探活成功（HTTP {resp.status_code}, {latency_ms}ms），已自动重新纳入 ACTIVE 调度池。",
                        severity="info",
                        dedup_key=f"relay:recover:{ch.id}",
                        cooldown_seconds=300,
                    )
                return {"channel_id": ch.id, "name": ch.name, "ok": True, "status": "ACTIVE", "latency_ms": latency_ms}

            if resp.status_code in {401, 403} and ch.auth_type in {"oauth_token", "cce_pool"}:
                evict_status = "AUTH_EXPIRED" if resp.status_code == 401 else "DISABLED_BANNED"
                ch_router.evict_dead_pool_channel(
                    db,
                    ch.id,
                    status=evict_status,
                    reason=f"patrol_http_{resp.status_code}",
                )
                return {
                    "channel_id": ch.id,
                    "name": ch.name,
                    "ok": False,
                    "status": evict_status,
                    "latency_ms": latency_ms,
                }

            ch_router.record_channel_failure(
                db,
                ch.id,
                reason=f"patrol_http_{resp.status_code}",
                retry_after_seconds=ch_router.parse_retry_after_seconds(resp.headers),
            )
            return {
                "channel_id": ch.id,
                "name": ch.name,
                "ok": False,
                "status": ch.status,
                "status_code": resp.status_code,
                "latency_ms": latency_ms,
            }
        except Exception as exc:  # noqa: BLE001
            ch.last_checked_at = utcnow()
            db.add(ch)
            db.commit()
            ch_router.record_channel_failure(db, ch.id, reason=f"patrol_net:{str(exc)[:100]}")
            return {"channel_id": ch.id, "name": ch.name, "ok": False, "status": ch.status, "detail": str(exc)[:160]}


async def run_patrol_cycle_once(session_factory: sessionmaker) -> dict[str, Any]:
    """Execute one complete health patrol + orphan lease sweep cycle."""
    now = utcnow()
    # 1. Reap expired stream pre-auth leases
    reaped = state_store.pop_expired_leases()
    if reaped:
        with session_factory() as db:
            for req_id, key_id, reserved_usd in reaped:
                if state_store.claim_settlement_once(req_id):
                    accounting.release_orphan_reservation(db, key_id, reserved_usd)

    # 2. Identify channels needing active patrol (pool/oauth channels + cooled-down CIRCUIT_OPEN channels)
    with session_factory() as db:
        rows = (
            db.query(RelayChannel)
            .filter(
                RelayChannel.health_check_enabled.is_(True),
                RelayChannel.status.in_(["ACTIVE", "CIRCUIT_OPEN"]),
            )
            .all()
        )
        targets = [
            ch.id
            for ch in rows
            if ch.auth_type in {"oauth_token", "cce_pool"}
            or (ch.status == "CIRCUIT_OPEN" and (ch.cooldown_until is None or ch.cooldown_until <= now))
        ]

    results = []
    for cid in targets:
        results.append(await probe_single_channel(session_factory, cid))

    return {
        "checked_channels": len(results),
        "reaped_orphan_leases": len(reaped),
        "results": results,
    }


async def background_patrol_loop(session_factory: sessionmaker, stop_event: asyncio.Event) -> None:
    """Long-running background patrol & daily auto-reconciliation loop attached to FastAPI lifespan."""
    interval = max(15, int(settings.patrol_interval_seconds or 120))
    last_reconciled_day = ""
    while not stop_event.is_set():
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
            break
        except asyncio.TimeoutError:
            pass
        if settings.patrol_enabled:
            try:
                await run_patrol_cycle_once(session_factory)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Patrol cycle error: %s", exc)
        if settings.reconcile_enabled:
            today = utcnow().strftime("%Y-%m-%d")
            if today != last_reconciled_day:
                try:
                    with session_factory() as db:
                        reconcile.run_reconciliation(db, window_hours=24, report_date=today)
                    last_reconciled_day = today
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Auto-reconciliation error: %s", exc)
