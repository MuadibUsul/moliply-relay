"""Active background health patrol for reverse/account-pool channels & orphan lease reaper.

Periodically inspects:
  1. `oauth_token` & `cce_pool` subscription channels (proactive token refresh +
     lightweight model/auth probe; auto-evicts dead/banned accounts as `DISABLED_BANNED` / `AUTH_EXPIRED`)
  2. `CIRCUIT_OPEN` channels whose cooldown has elapsed (auto-recovers healthy channels to `ACTIVE`)
  3. Expired SQL credit reservations so workers that stop release unused holds.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
import logging
import time
from typing import Any

import httpx
from sqlalchemy import update
from sqlalchemy.orm import sessionmaker

from app.alerts import send_ops_alert
from app.config import settings
from app.engine import account_pool, accounting, adapters, credentials, model_discovery, reconcile, router as ch_router, subscription_accounts, subscription_pool
from app.engine.state_store import state_store
from app.models import RelayChannel, RelayModelPrice, utcnow

logger = logging.getLogger(__name__)
_PROACTIVE_REFRESH_WINDOW = timedelta(minutes=15)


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
            # Proactive pre-refresh: renew OAuth/subscription tokens expiring within 15 minutes
            # in the background so live user requests never pay refresh latency or 401 retries.
            force_pre_refresh = bool(
                ch.token_expires_at is not None
                and ch.token_expires_at <= utcnow() + _PROACTIVE_REFRESH_WINDOW
                and (
                    managed is not None
                    or (ch.auth_type or "").strip().lower() in {"oauth_token", "gcp_service_account"}
                )
            )
            cred = await credentials.resolve_channel_credential(db, ch, force_refresh=force_pre_refresh)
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
        if status_code is not None or detail.startswith("probe_network_error:"):
            state_store.record_channel_telemetry(channel_id, ttft_ms=latency_ms if ok else None, ok=ok)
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


def evaluate_pool_health(db, *, notify: bool = True) -> list[dict[str, Any]]:
    """Inspect healthy capacity ratio per `(group_slug, protocol)` and alert before pool exhaustion."""
    now = utcnow()
    today_str = now.strftime("%Y-%m-%d")
    rows = (
        db.query(RelayChannel)
        .filter(RelayChannel.status != "DISABLED")
        .all()
    )
    pools: dict[tuple[str, str], dict[str, int]] = {}
    for ch in rows:
        key = ((ch.group_slug or "default").strip().lower(), (ch.protocol or "openai").strip().lower())
        stat = pools.setdefault(key, {"total": 0, "healthy": 0})
        if (ch.auth_type or "").lower() == subscription_pool.SUBSCRIPTION_POOL_AUTH:
            # A pool counts once per account, using its account-level watermark so
            # a drained pool registers here too (and its own alert covers detail).
            stats = subscription_pool.channel_stats(db, ch.id)
            stat["total"] += max(1, int(stats["total"]))
            stat["healthy"] += int(stats["active"])
            stat["pooled"] = 1
            continue
        stat["total"] += 1
        if (
            ch.status == "ACTIVE"
            and ch_router._channel_within_budget(ch, today_str)
            and not credentials.subscription_limit_active(ch)
        ):
            stat["healthy"] += 1

    alerts: list[dict[str, Any]] = []
    for (grp, proto), stat in sorted(pools.items()):
        total = stat["total"]
        healthy = stat["healthy"]
        ratio = (healthy / total) if total > 0 else 1.0
        if healthy == 0 or (total >= 2 and ratio < 0.25):
            entry = {
                "group_slug": grp,
                "protocol": proto,
                "healthy": healthy,
                "total": total,
                "healthy_ratio": round(ratio, 4),
            }
            alerts.append(entry)
            if notify:
                sev = "error" if healthy == 0 else "warning"
                title = "号池健康渠道已耗尽 (0 可用)" if healthy == 0 else "号池健康水位告急 (<25%)"
                send_ops_alert(
                    title,
                    f"分组 [{grp}] 协议 `{proto}` 当前健康渠道仅剩 {healthy}/{total}（{ratio * 100:.0f}%），请尽快补充号池或排查熔断/封禁原因。",
                    severity=sev,
                    dedup_key=f"relay:pool_low:{grp}:{proto}:{healthy == 0}",
                    cooldown_seconds=600,
                    metadata=entry,
                )
    return alerts


def check_pricing_margin_safety(db: Any, *, notify: bool = True) -> list[dict[str, Any]]:
    """Detect inverted or suspiciously low retail margins on active models."""
    rows = db.query(RelayModelPrice).filter(RelayModelPrice.active.is_(True)).all()
    flagged: list[dict[str, Any]] = []
    for p in rows:
        mult = float(p.retail_multiplier or 1.0)
        in_p = float(p.input_per_1m or 0)
        out_p = float(p.output_per_1m or 0)
        if mult < 0.85 or (in_p == 0 and out_p > 0):
            flagged.append({"model": p.model_pattern, "retail_multiplier": mult, "input_per_1m": in_p, "output_per_1m": out_p})
    if flagged and notify:
        sample = ", ".join(f"{x['model']} ({x['retail_multiplier']}x)" for x in flagged[:5])
        send_ops_alert(
            "模型定价倒挂/低毛利预警",
            f"检测到 {len(flagged)} 个已上架模型存在低倍率或零输入价风险：{sample}，请及时核对模型定价避免亏本。",
            severity="warning",
            dedup_key="relay:pricing_margin_inversion",
            cooldown_seconds=3600,
            metadata={"flagged_count": len(flagged)},
        )
    return flagged


async def run_patrol_cycle_once(session_factory: sessionmaker, *, probe_channels: bool = True) -> dict[str, Any]:
    """Execute one complete health patrol + orphan lease sweep cycle."""
    now = utcnow()
    with session_factory() as db:
        reaped = accounting.reap_expired_reservations(db, now=now)
        recovered_daily = ch_router.recover_elapsed_daily_caps(db, today_str=now.strftime("%Y-%m-%d"))
    if not probe_channels:
        return {"checked_channels": 0, "reaped_orphan_leases": reaped, "recovered_daily_caps": recovered_daily, "results": [], "low_pools": []}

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
        # Pooled plan channels have no channel-level credential: their accounts
        # are refreshed, probed and warmed per row by `subscription_pool`.
        targets = [cid for cid in targets if not _is_subscription_pool(db, cid)]

    sem = asyncio.Semaphore(max(1, int(settings.patrol_concurrency or 12)))

    async def _probe_bounded(cid: int) -> dict[str, Any]:
        async with sem:
            return await probe_single_channel(session_factory, cid)

    results = list(await asyncio.gather(*(_probe_bounded(cid) for cid in targets)))
    pool_patrol = await account_pool.patrol_account_pools(session_factory)
    sub_pool_patrol: dict[str, Any] = {}
    warm_result: dict[str, Any] = {}
    if subscription_pool_enabled():
        sub_pool_patrol = await subscription_pool.patrol(session_factory)
        with session_factory() as db:
            reclaimed = subscription_pool.reclaim_idle_proxies(db)
        sub_pool_patrol["reclaimed_egress"] = reclaimed
        if bool(getattr(settings, "warm_enabled", False)):
            warm_result = await _warm_cycle(session_factory)
    with session_factory() as db:
        low_pools = evaluate_pool_health(db, notify=True)
        margin_alerts = check_pricing_margin_safety(db, notify=True)

    return {
        "checked_channels": len(results),
        "reaped_orphan_leases": reaped,
        "recovered_daily_caps": recovered_daily,
        "results": results,
        "low_pools": low_pools,
        "account_pool_patrol": pool_patrol,
        "margin_alerts": margin_alerts,
        "subscription_pool_patrol": sub_pool_patrol,
        "warming": warm_result,
    }


def subscription_pool_enabled() -> bool:
    return bool(getattr(settings, "subscription_pool_enabled", False))


def _is_subscription_pool(db, channel_id: int) -> bool:
    ch = db.get(RelayChannel, channel_id)
    return ch is not None and (ch.auth_type or "").lower() == subscription_pool.SUBSCRIPTION_POOL_AUTH


async def _warm_cycle(session_factory) -> dict[str, Any]:
    """Keep idle plan accounts awake without competing with live traffic."""
    with session_factory() as db:
        ids = subscription_pool.warm_candidates(db, int(settings.warm_concurrency or 5))
    sem = asyncio.Semaphore(max(1, int(settings.warm_concurrency or 5)))

    async def _one(aid: int) -> bool:
        async with sem:
            return await subscription_pool.warm_account(session_factory, aid)

    results = await asyncio.gather(*(_one(aid) for aid in ids)) if ids else []
    return {"attempted": len(ids), "ok": sum(1 for r in results if r)}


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
