"""Active background health patrol for reverse/account-pool channels & orphan lease reaper.

Periodically inspects:
  1. `oauth_token` & `cce_pool` subscription channels (proactive token refresh +
     lightweight model/auth probe; auto-evicts dead/banned accounts as `DISABLED_BANNED` / `AUTH_EXPIRED`)
  2. `CIRCUIT_OPEN` channels whose cooldown has elapsed (auto-recovers healthy channels to `ACTIVE`)
  3. Expired SQL credit reservations so workers that stop release unused holds.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

import httpx
from sqlalchemy import update
from sqlalchemy.orm import sessionmaker

from app.alerts import send_ops_alert
from app.config import settings
from app.engine import accounting, adapters, credentials, model_discovery, reconcile, router as ch_router, subscription_accounts
from app.models import RelayChannel, utcnow

logger = logging.getLogger(__name__)


async def probe_single_channel(
    session_factory: sessionmaker, channel_id: int, *, update_status: bool = True,
) -> dict[str, Any]:
    """Check provider authentication and optionally update the existing routing state."""
    with session_factory() as db:
        ch = db.get(RelayChannel, channel_id)
        if ch is None:
            return {"channel_id": channel_id, "ok": False, "detail": "not_found"}

        t0 = time.monotonic()
        status_code, detail, headers = None, "", None
        probe_payload: Any = None
        managed = subscription_accounts.provider_for_auth(ch.auth_type)
        if managed is not None and credentials.subscription_limit_active(ch):
            return {
                "channel_id": channel_id, "name": ch.name, "ok": False, "status": ch.status,
                "status_code": 429, "latency_ms": 0, "detail": ch.last_error,
            }
        try:
            cred = await credentials.resolve_channel_credential(db, ch)
        except credentials.CredentialRefreshUnavailable:
            detail = "credential_refresh_unavailable"
        except credentials.CredentialError:
            detail = "credential_unavailable"
        else:
            attempt_credential = ch.credentials_enc
            probe_path = "/v1/models" if ch.protocol in {"openai", "anthropic"} else "/v1beta/models"
            base = ch.base_url.rstrip("/")
            if base.endswith("/v1") and probe_path.startswith("/v1/"):
                probe_path = probe_path[3:]
            elif base.endswith("/v1beta") and probe_path.startswith("/v1beta/"):
                probe_path = probe_path[7:]

            outbound = adapters.build_upstream_headers({"Accept": "application/json"}, cred)
            if ch.protocol == "anthropic":
                outbound.setdefault("anthropic-version", "2023-06-01")
            try:
                async with httpx.AsyncClient(proxy=cred.proxy_url, timeout=10.0, follow_redirects=False, trust_env=managed is None) as client:
                    if managed is not None and managed.key == "gemini":
                        # Code Assist has no model catalog route; the tier
                        # lookup is the cheapest authenticated call.
                        resp = await client.post(
                            base + "/v1internal:loadCodeAssist",
                            headers=outbound,
                            json={"metadata": {"ideType": "GEMINI_CLI", "pluginType": "GEMINI"}},
                        )
                    else:
                        resp = await client.get(base + probe_path, headers=outbound)
                status_code, headers = resp.status_code, resp.headers
                if 200 <= status_code < 300:
                    try:
                        probe_payload = resp.json()
                    except ValueError:
                        probe_payload = None
            except (httpx.HTTPError, httpx.InvalidURL, ValueError, ImportError) as exc:
                detail = f"probe_network_error:{type(exc).__name__}"

        latency_ms = int((time.monotonic() - t0) * 1000)
        ok = status_code is not None and 200 <= status_code < 300
        discovery_res = {"discovered": 0, "added": [], "skipped_existing": 0, "missing_avatars": []}
        if ok:
            discovered_ids = model_discovery.extract_discovered_model_ids(ch.protocol, probe_payload)
            if not discovered_ids and ch.models_json:
                discovered_ids = [str(m).strip() for m in ch.models_json if str(m).strip() and "*" not in str(m)]
            if discovered_ids:
                try:
                    discovery_res = model_discovery.sync_discovered_models_to_plaza(
                        db, channel=ch, model_ids=discovered_ids,
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Model plaza sync failed for channel %s: %s", channel_id, exc)
        if update_status:
            db.execute(update(RelayChannel).where(RelayChannel.id == channel_id).values(last_checked_at=utcnow()))
            db.commit()
            ch = db.get(RelayChannel, channel_id, populate_existing=True)
            if ch is None:
                return {"channel_id": channel_id, "ok": False, "detail": "not_found"}
            was_open = ch.status == "CIRCUIT_OPEN"
            if ok:
                ch_router.record_channel_success(db, channel_id)
            elif managed is not None and status_code == 401:
                ch_router.evict_dead_pool_channel(db, channel_id, status="AUTH_EXPIRED", reason="patrol_http_401", expected_credentials_enc=attempt_credential)
            elif managed is not None:
                pass  # Catalog policy or availability does not revoke a plan grant.
            elif status_code in {401, 403} and ch.auth_type in {"oauth_token", "cce_pool"}:
                ch_router.evict_dead_pool_channel(
                    db, channel_id,
                    status="AUTH_EXPIRED" if status_code == 401 else "DISABLED_BANNED",
                    reason=f"patrol_http_{status_code}",
                )
            elif status_code is not None or detail.startswith("probe_network_error:"):
                ch_router.record_channel_failure(
                    db, channel_id,
                    reason=f"patrol_http_{status_code}" if status_code is not None else detail,
                    retry_after_seconds=ch_router.parse_retry_after_seconds(headers),
                )
            ch = db.get(RelayChannel, channel_id, populate_existing=True)
            if ch is None:
                return {"channel_id": channel_id, "ok": False, "detail": "not_found"}
            if ok and was_open and ch.status == "ACTIVE":
                send_ops_alert(
                    "中转上游渠道巡检自愈恢复",
                    f"渠道 {ch.name} 主动探活成功（HTTP {status_code}, {latency_ms}ms），已恢复调度。",
                    severity="info", dedup_key=f"relay:recover:{channel_id}", cooldown_seconds=300,
                )

        return {
            "channel_id": channel_id, "name": ch.name, "ok": ok, "status": ch.status,
            "status_code": status_code, "latency_ms": latency_ms, "detail": detail,
            "discovered_models": discovery_res["discovered"],
            "added_to_plaza": discovery_res["added"],
            "missing_avatars": discovery_res["missing_avatars"],
        }


async def run_patrol_cycle_once(session_factory: sessionmaker, *, probe_channels: bool = True) -> dict[str, Any]:
    """Execute one complete health patrol + orphan lease sweep cycle."""
    now = utcnow()
    with session_factory() as db:
        reaped = accounting.reap_expired_reservations(db, now=now)
        recovered_daily = ch_router.recover_elapsed_daily_caps(db, today_str=now.strftime("%Y-%m-%d"))
    if not probe_channels:
        return {"checked_channels": 0, "reaped_orphan_leases": reaped, "recovered_daily_caps": recovered_daily, "results": []}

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
            if ch.auth_type in {"oauth_token", "cce_pool", "gcp_service_account"} | set(subscription_accounts.SUBSCRIPTION_AUTH_TYPES)
            or (ch.status == "CIRCUIT_OPEN" and (ch.cooldown_until is None or ch.cooldown_until <= now))
        ]

    sem = asyncio.Semaphore(max(1, int(settings.patrol_concurrency or 12)))

    async def _probe_bounded(cid: int) -> dict[str, Any]:
        async with sem:
            return await probe_single_channel(session_factory, cid)

    results = list(await asyncio.gather(*(_probe_bounded(cid) for cid in targets)))

    return {
        "checked_channels": len(results),
        "reaped_orphan_leases": reaped,
        "recovered_daily_caps": recovered_daily,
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
        try:
            await run_patrol_cycle_once(session_factory, probe_channels=settings.patrol_enabled)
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
