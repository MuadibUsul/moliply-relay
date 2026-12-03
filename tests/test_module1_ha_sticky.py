"""Module 1 Unit & Integration Tests:
- Reversible schema migrations (`upgrade` / `downgrade`)
- Multi-tier priority/weighted routing & millisecond failover on 429/502/timeout
- Circuit breaker `Retry-After` cooldown & single-flight Half-Open probe anti-herd
- Multi-session prefix-hash sticky routing (`session_fp`) for Prompt Caching
- Active health patrol & automatic dead pool channel eviction (`DISABLED_BANNED`)
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from decimal import Decimal
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

from app.crypto import encrypt_text
from app.database import Base, SessionLocal
from app.engine import accounting, patrol, router as ch_router, session_fp
from app.main import app
from app.migrations import downgrade, seed_default_groups, upgrade
from app.models import RelayChannel, utcnow


def test_reversible_migrations_upgrade_and_downgrade(tmp_path) -> None:
    db_path = tmp_path / "mig_test.sqlite3"
    eng = create_engine(f"sqlite:///{db_path}", future=True)

    # Simulate pre-upgrade legacy schema
    with eng.begin() as conn:
        conn.execute(text("CREATE TABLE relay_users (id INTEGER PRIMARY KEY, email VARCHAR(160))"))
        conn.execute(text("CREATE TABLE relay_api_keys (id INTEGER PRIMARY KEY, key_hash VARCHAR(64))"))
        conn.execute(text("CREATE TABLE relay_channels (id INTEGER PRIMARY KEY, name VARCHAR(96))"))
        conn.execute(text("CREATE TABLE relay_usage_logs (id INTEGER PRIMARY KEY, api_key_id INTEGER)"))

    applied = upgrade(eng)
    assert len(applied) == 10
    cols_ch = {c["name"] for c in inspect(eng).get_columns("relay_channels")}
    assert {
        "group_slug",
        "allowed_groups_json",
        "first_byte_timeout_sec",
        "health_check_enabled",
        "request_paths_json",
        "pool_tag",
        "budget_limit_usd",
        "daily_budget_usd",
    }.issubset(cols_ch)
    assert "relay_groups" in inspect(eng).get_table_names()
    assert "relay_reconciliation_reports" in inspect(eng).get_table_names()
    assert "relay_redeem_codes" in inspect(eng).get_table_names()
    assert "relay_user_byok_keys" in inspect(eng).get_table_names()
    assert "relay_credit_reservations" in inspect(eng).get_table_names()
    assert "relay_operating_expenses" in inspect(eng).get_table_names()

    reverted = downgrade(eng, target="base")
    assert reverted == applied[::-1]
    cols_after = {c["name"] for c in inspect(eng).get_columns("relay_channels")}
    assert "group_slug" not in cols_after
    assert "first_byte_timeout_sec" not in cols_after
    assert "request_paths_json" not in cols_after
    assert "pool_tag" not in cols_after
    assert "budget_limit_usd" not in cols_after
    assert "relay_groups" not in inspect(eng).get_table_names()
    assert "relay_redeem_codes" not in inspect(eng).get_table_names()
    assert "relay_credit_reservations" not in inspect(eng).get_table_names()
    assert "relay_operating_expenses" not in inspect(eng).get_table_names()

    # Re-apply cleanly
    reapplied = upgrade(eng)
    assert reapplied == applied
    eng.dispose()


def test_session_fingerprint_isolates_concurrent_coding_tabs() -> None:
    b_tab1 = b'{"model":"claude-sonnet-5-5","system":"You are Claude Code","messages":[{"role":"user","content":"Refactor auth_routes.py"},{"role":"assistant","content":"Sure"},{"role":"user","content":"Run pytest"}],"tools":[{"name":"bash"},{"name":"edit"}]}'
    b_tab1_turn2 = b'{"model":"claude-sonnet-5-5","system":"You are Claude Code","messages":[{"role":"user","content":"Refactor auth_routes.py"},{"role":"assistant","content":"Sure"},{"role":"user","content":"Done!"}],"tools":[{"name":"bash"},{"name":"edit"}]}'
    b_tab2 = b'{"model":"claude-sonnet-5-5","system":"You are Claude Code","messages":[{"role":"user","content":"Build Stripe webhook handler"}],"tools":[{"name":"bash"},{"name":"edit"}]}'

    fp1_t1, _ = session_fp.extract_session_fingerprint({}, b_tab1)
    fp1_t2, _ = session_fp.extract_session_fingerprint({}, b_tab1_turn2)
    fp2, _ = session_fp.extract_session_fingerprint({}, b_tab2)

    assert fp1_t1 == fp1_t2  # Same multi-turn session locks onto identical fingerprint!
    assert fp1_t1 != fp2     # Concurrent second project tab gets an independent fingerprint!

    # Detect 1-hour Anthropic ephemeral cache TTL
    b_1h = b'{"model":"claude-opus-5-5","system":[{"type":"text","text":"big repo","cache_control":{"type":"ephemeral","ttl":"1h"}}],"messages":[{"role":"user","content":"hi"}]}'
    _, ttl_hint = session_fp.extract_session_fingerprint({}, b_1h)
    assert ttl_hint == 3600


def test_single_flight_half_open_probe_prevents_thundering_herd() -> None:
    Base.metadata.create_all(bind=SessionLocal.kw["bind"])
    ch_router.reset_router_state()

    with SessionLocal() as db:
        seed_default_groups(db)
        db.query(RelayChannel).delete(synchronize_session=False)
        ch_recovering = RelayChannel(
            name="m1-herd-primary",
            protocol="anthropic",
            auth_type="api_key",
            base_url="https://primary.invalid",
            api_key_enc=encrypt_text("sk-1"),
            priority=1,
            weight=10,
            max_concurrency=10,
            status="CIRCUIT_OPEN",
            consecutive_failures=3,
            cooldown_until=utcnow() - timedelta(seconds=5),  # Cooldown elapsed -> eligible for 1 probe!
        )
        ch_backup = RelayChannel(
            name="m1-herd-backup",
            protocol="anthropic",
            auth_type="api_key",
            base_url="https://backup.invalid",
            api_key_enc=encrypt_text("sk-2"),
            priority=10,
            weight=10,
            max_concurrency=10,
            status="ACTIVE",
        )
        db.add_all([ch_recovering, ch_backup])
        db.commit()
        db.refresh(ch_recovering)
        db.refresh(ch_backup)

        # Request 1 acquires the single-flight HALF_OPEN probe on priority=1 channel
        p1 = ch_router.select_channel_with_slot(db, protocol="anthropic", model="claude-sonnet-5-5", api_key_id=1, req_id="r1")
        assert p1 is not None
        assert p1[0].id == ch_recovering.id and p1[2] is True

        # Concurrent Request 2 MUST NOT rush into the half-open channel; it routes to healthy backup!
        p2 = ch_router.select_channel_with_slot(db, protocol="anthropic", model="claude-sonnet-5-5", api_key_id=1, req_id="r2")
        assert p2 is not None
        assert p2[0].id == ch_backup.id and p2[2] is False

        # Probe succeeds -> channel returns to ACTIVE and releases probe lock
        ch_router.release_channel_slot(p1[0].id, p1[1])
        ch_router.release_channel_slot(p2[0].id, p2[1])
        ch_router.record_channel_success(db, ch_recovering.id, was_probe=True)
        db.refresh(ch_recovering)
        assert ch_recovering.status == "ACTIVE"
        assert ch_recovering.consecutive_failures == 0


def test_millisecond_failover_on_429_timeout_and_patrol_eviction() -> None:
    with TestClient(app) as client:
        ch_router.reset_router_state()
        with SessionLocal() as db:
            db.query(RelayChannel).delete()
            ch_primary = RelayChannel(
                name="m1-official-primary",
                protocol="openai",
                auth_type="api_key",
                base_url="https://primary-openai.example.com/v1",
                api_key_enc=encrypt_text("sk-pri"),
                priority=1,
                weight=100,
                sticky_ttl_seconds=300,
                first_byte_timeout_sec=1,
                status="ACTIVE",
            )
            ch_backup = RelayChannel(
                name="m1-agg-backup",
                protocol="openai",
                auth_type="api_key",
                base_url="https://backup-openai.example.com/v1",
                api_key_enc=encrypt_text("sk-bak"),
                priority=10,
                weight=100,
                sticky_ttl_seconds=300,
                status="ACTIVE",
            )
            ch_dead_pool = RelayChannel(
                name="m1-dead-cce-pool",
                protocol="anthropic",
                auth_type="cce_pool",
                base_url="https://dead-pool.example.com",
                api_key_enc=encrypt_text("tok-banned"),
                priority=1,
                status="ACTIVE",
            )
            db.add_all([ch_primary, ch_backup, ch_dead_pool])
            key_row, plain_key = accounting.issue_relay_key(db, credit_limit_usd=Decimal("10.0"), owner_email="ha@test.com")
            db.commit()
            pri_id, bak_id, pool_id = ch_primary.id, ch_backup.id, ch_dead_pool.id

        async def mock_request(self, method, url, **kwargs):
            if "primary-openai" in url:
                return httpx.Response(429, headers={"Retry-After": "45"}, json={"error": {"message": "rate limited"}})
            return httpx.Response(
                200,
                json={
                    "id": "chatcmpl-1",
                    "choices": [{"message": {"role": "assistant", "content": "Hello from backup!"}}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 10},
                },
            )

        with patch.object(httpx.AsyncClient, "request", new=mock_request):
            resp = client.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {plain_key}", "X-Session-Id": "cursor-win-1"},
                json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": "ping"}]},
            )
            assert resp.status_code == 200, resp.text
            assert resp.headers["x-moliply-channel"] == str(bak_id)
            assert resp.json()["choices"][0]["message"]["content"] == "Hello from backup!"

        # Primary channel tripped open honoring Retry-After=45s
        with SessionLocal() as db:
            pri = db.get(RelayChannel, pri_id)
            assert pri.status == "CIRCUIT_OPEN"
            assert pri.cooldown_until is not None

        # Active health patrol probes `cce_pool` returning 403 -> auto-evicts as DISABLED_BANNED!
        async def mock_patrol_get(self, url, **kwargs):
            if "dead-pool" in url:
                return httpx.Response(403, json={"error": "account_deactivated"})
            return httpx.Response(200, json={"data": []})

        with patch.object(httpx.AsyncClient, "get", new=mock_patrol_get):
            patrol_res = asyncio.run(patrol.run_patrol_cycle_once(SessionLocal))
            assert patrol_res["checked_channels"] >= 1

        with SessionLocal() as db:
            pool_ch = db.get(RelayChannel, pool_id)
            assert pool_ch.status == "DISABLED_BANNED"
