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
    assert len(applied) == 13
    cols_usage = {c["name"] for c in inspect(eng).get_columns("relay_usage_logs")}
    assert {"cache_read_tokens", "cache_creation_tokens", "saved_amount_usd"}.issubset(cols_usage)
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


def test_session_fingerprint_priority_sanitization_and_protocols() -> None:
    # 1. Explicit header priority: X-Session-ID beats X-Conversation-ID & metadata.user_id
    body_meta = b'{"model":"claude-sonnet-5-5","metadata":{"user_id":"claude-session-abc"},"messages":[{"role":"user","content":"hi"}]}'
    fp_hdr_1, _ = session_fp.extract_session_fingerprint(
        {"X-Session-ID": "  sess-123\r\n\t ", "X-Conversation-ID": "conv-999"}, body_meta, api_key_id=7, model="claude-sonnet-5-5"
    )
    fp_hdr_1_clean, _ = session_fp.extract_session_fingerprint(
        {"x-session-id": "sess-123"}, body_meta, api_key_id=7, model="claude-sonnet-5-5"
    )
    assert fp_hdr_1 == fp_hdr_1_clean

    # 128-char cap on maliciously long session header
    long_base = "a" * 128
    fp_long_a, _ = session_fp.extract_session_fingerprint({"X-Session-ID": long_base + "EXTRA1"}, b"{}", api_key_id=7, model="claude-sonnet-5-5")
    fp_long_b, _ = session_fp.extract_session_fingerprint({"X-Session-ID": long_base + "EXTRA2"}, b"{}", api_key_id=7, model="claude-sonnet-5-5")
    assert fp_long_a == fp_long_b

    # Different API key or model gets distinct fingerprint
    fp_other_key, _ = session_fp.extract_session_fingerprint({"X-Session-ID": "sess-123"}, body_meta, api_key_id=8, model="claude-sonnet-5-5")
    assert fp_other_key != fp_hdr_1

    # 2. Anthropic metadata.user_id survives Claude Code `/compact` (different messages, same metadata.user_id)
    body_compact = b'{"model":"claude-sonnet-5-5","metadata":{"user_id":"claude-session-abc"},"messages":[{"role":"user","content":"compacted summary"}]}'
    fp_m1, _ = session_fp.extract_session_fingerprint({}, body_meta, api_key_id=7, model="claude-sonnet-5-5")
    fp_m2, _ = session_fp.extract_session_fingerprint({}, body_compact, api_key_id=7, model="claude-sonnet-5-5")
    assert fp_m1 == fp_m2

    # 3. Anthropic chunked system ignores dynamic cache_control & stabilizes across turns
    anth_t1 = b'{"model":"claude-sonnet-5-5","system":[{"type":"text","text":"You are a coding agent.","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"Fix   login bug"}]}'
    anth_t50 = b'{"model":"claude-sonnet-5-5","system":[{"type":"text","text":"You are a coding agent."}],"messages":[{"role":"user","content":"Fix login bug"},{"role":"assistant","content":"Done"},{"role":"user","content":"Now write tests"}]}'
    fp_a1, _ = session_fp.extract_session_fingerprint({}, anth_t1, api_key_id=7, model="claude-sonnet-5-5")
    fp_a50, _ = session_fp.extract_session_fingerprint({}, anth_t50, api_key_id=7, model="claude-sonnet-5-5")
    assert fp_a1 == fp_a50

    # 4. OpenAI /v1/responses (Codex CLI) instructions + first input stability (first 512 chars)
    resp_t1 = b'{"model":"gpt-6.2-sol","instructions":"Codex workspace rules","input":[{"role":"user","content":[{"type":"input_text","text":"Audit router.py"}]}]}'
    resp_t20 = b'{"model":"gpt-6.2-sol","instructions":"Codex   workspace   rules","input":[{"role":"user","content":[{"type":"input_text","text":"Audit router.py"}]},{"role":"assistant","content":"ok"},{"role":"user","content":"next step"}]}'
    fp_r1, _ = session_fp.extract_session_fingerprint({}, resp_t1, api_key_id=7, model="gpt-6.2-sol")
    fp_r20, _ = session_fp.extract_session_fingerprint({}, resp_t20, api_key_id=7, model="gpt-6.2-sol")
    assert fp_r1 == fp_r20


def test_sticky_double_layer_pinning_lru_eviction_and_cas_anti_herd(monkeypatch) -> None:
    import json as _json
    from app.config import settings
    from app.engine import credentials
    from app.engine.state_store import state_store

    state_store.reset_all()
    monkeypatch.setattr(settings, "sticky_memory_max_entries", 3)

    # Double-layer binding stores channel_id + credential_id + account_id
    state_store.set_sticky("s1", 10, 600, credential_id="sub-a", account_id="acct-1")
    state_store.set_sticky("s2", 11, 600, credential_id="sub-b", account_id="acct-2")
    state_store.set_sticky("s3", 12, 600, credential_id="sub-c", account_id="acct-3")
    # Touch s1 so s2 becomes the LRU entry
    hit = state_store.get_and_touch_sticky_binding("s1", 600)
    assert hit == {"channel_id": 10, "credential_id": "sub-a", "account_id": "acct-1"}
    # Insert s4 -> evicts s2 (LRU), keeping s1, s3, s4
    state_store.set_sticky("s4", 13, 600, credential_id="sub-d", account_id="acct-4")
    assert state_store.get_and_touch_sticky_binding("s2", 600) is None
    assert state_store.get_and_touch_sticky("s1", 600) == 10

    # CAS anti-herd: sibling 1 fails over 10 -> 20; sibling 2 trying 10 -> 30 must NOT overwrite 20
    assert state_store.set_sticky("s1", 20, 600, credential_id="sub-new", expected_old_channel_id=10) is True
    assert state_store.set_sticky("s1", 30, 600, credential_id="sub-other", expected_old_channel_id=10) is False
    assert state_store.get_and_touch_sticky_binding("s1", 600)["channel_id"] == 20

    # Sub-key credential pinning & fallback when preferred sub-key is excluded
    ch = RelayChannel(
        id=99,
        name="multi-subkey-ch",
        protocol="anthropic",
        auth_type="api_key",
        base_url="https://api.anthropic.com",
        api_key_enc=encrypt_text("sk-primary"),
        credentials_enc=encrypt_text(_json.dumps({
            "sub_keys": [
                {"id": "k1", "api_key": "sk-sub-1", "account_id": "org-1"},
                {"id": "k2", "api_key": "sk-sub-2", "account_id": "org-2"},
            ]
        })),
        status="ACTIVE",
    )
    c_pin = asyncio.run(credentials.resolve_channel_credential(None, ch, preferred_credential_id="k2"))
    assert c_pin.secret == "sk-sub-2" and c_pin.credential_id == "k2" and c_pin.account_id == "org-2"
    c_fb = asyncio.run(credentials.resolve_channel_credential(None, ch, preferred_credential_id="k2", exclude_credential_ids={"k2"}))
    assert c_fb.secret == "sk-sub-1" and c_fb.credential_id == "k1"


def test_400_client_error_does_not_unbind_sticky_and_529_rebinds() -> None:
    with TestClient(app) as client:
        ch_router.reset_router_state()
        with SessionLocal() as db:
            db.query(RelayChannel).delete()
            ch1 = RelayChannel(
                name="sticky-ch-1",
                protocol="anthropic",
                auth_type="api_key",
                base_url="https://anth-1.example.com",
                api_key_enc=encrypt_text("sk-anth-1"),
                priority=1,
                weight=100,
                sticky_ttl_seconds=600,
                status="ACTIVE",
            )
            ch2 = RelayChannel(
                name="sticky-ch-2",
                protocol="anthropic",
                auth_type="api_key",
                base_url="https://anth-2.example.com",
                api_key_enc=encrypt_text("sk-anth-2"),
                priority=10,
                weight=100,
                sticky_ttl_seconds=600,
                status="ACTIVE",
            )
            db.add_all([ch1, ch2])
            _, plain_key = accounting.issue_relay_key(db, credit_limit_usd=Decimal("10.0"), owner_email="pin@test.com")
            db.commit()
            ch1_id, ch2_id = ch1.id, ch2.id

        mode = {"ch1": 200}

        async def mock_request(self, method, url, **kwargs):
            if "anth-1" in url:
                if mode["ch1"] == 400:
                    return httpx.Response(400, json={"type": "error", "error": {"type": "invalid_request_error", "message": "bad param"}})
                if mode["ch1"] == 529:
                    return httpx.Response(529, json={"type": "error", "error": {"type": "overloaded_error", "message": "overloaded"}})
                return httpx.Response(200, json={"id": "msg_1", "content": [{"type": "text", "text": "ok1"}], "usage": {"input_tokens": 10, "output_tokens": 5}})
            return httpx.Response(200, json={"id": "msg_2", "content": [{"type": "text", "text": "ok2"}], "usage": {"input_tokens": 10, "output_tokens": 5}})

        hdrs = {"x-api-key": plain_key, "X-Session-ID": "claude-code-400-test"}
        body = {"model": "claude-sonnet-5-5", "max_tokens": 64, "messages": [{"role": "user", "content": "hello"}]}

        with patch.object(httpx.AsyncClient, "request", new=mock_request):
            # Turn 1 pins to ch1
            r1 = client.post("/v1/messages", headers=hdrs, json=body)
            assert r1.status_code == 200 and r1.headers["x-moliply-channel"] == str(ch1_id)

            # Turn 2 returns 400 -> must NOT unbind ch1!
            mode["ch1"] = 400
            r2 = client.post("/v1/messages", headers=hdrs, json=body)
            assert r2.status_code == 400 and r2.headers["x-moliply-channel"] == str(ch1_id)

            # Turn 3 returns 200 -> still pinned to ch1!
            mode["ch1"] = 200
            r3 = client.post("/v1/messages", headers=hdrs, json=body)
            assert r3.status_code == 200 and r3.headers["x-moliply-channel"] == str(ch1_id)

            # Turn 4 ch1 returns 529 Overloaded -> automatically fails over & re-pins to ch2!
            mode["ch1"] = 529
            r4 = client.post("/v1/messages", headers=hdrs, json=body)
            assert r4.status_code == 200 and r4.headers["x-moliply-channel"] == str(ch2_id)

            # Turn 5 -> stays pinned on ch2 even if ch1 recovers!
            mode["ch1"] = 200
            r5 = client.post("/v1/messages", headers=hdrs, json=body)
            assert r5.status_code == 200 and r5.headers["x-moliply-channel"] == str(ch2_id)
