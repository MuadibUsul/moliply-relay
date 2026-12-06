"""Tests for commercial multi-key / cloud channel pool management:
- Batch channel import with deduplication, custom labels, sequential naming, and round-robin proxy binding
- Bulk pool operations (enable, disable, reset_circuit, reset_daily_usage, delete_dead, probe)
- Per-channel daily & total budget caps with automatic failover and UTC midnight recovery
- Predictive rate-limit header watermark routing and sticky spillover
- Google Cloud Service Account (RFC 7523 RS256 JWT) single-flight OAuth2 token exchange
"""

from __future__ import annotations

import asyncio
from decimal import Decimal
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import httpx
import jwt

from app.config import settings
from app.crypto import create_jwt, decrypt_text, encrypt_text
from app.database import SessionLocal, init_db
from app.engine import accounting, credentials, patrol, router as ch_router
from app.engine.state_store import state_store
from app.main import app
from app.models import RelayChannel, RelayGroup


def _admin_headers() -> dict[str, str]:
    tok, _ = create_jwt(settings.admin_username, role="admin", ttl_seconds=3600)
    return {"Authorization": f"Bearer {tok}"}


def test_official_pool_routes_through_a_verified_backup_in_its_group(monkeypatch) -> None:
    model = "gpt-4o-mini"
    primary, backup = "sk-test-official-primary", "sk-test-official-backup"
    group, other_group = "e2e-official-test", "e2e-official-external"
    chat_attempts = []

    async def official_request(self, method, url, **kwargs):
        assert httpx.URL(url).host == "api.openai.com"
        path = httpx.URL(url).path
        key = httpx.Headers(kwargs["headers"])["Authorization"]
        if method == "GET":
            assert path == "/v1/models"
            assert key in {f"Bearer {primary}", f"Bearer {backup}"}
            return httpx.Response(200, json={"data": [{"id": model}]})
        assert method == "POST" and path == "/v1/chat/completions"
        chat_attempts.append(key)
        if key == f"Bearer {primary}":
            return httpx.Response(429, headers={"Retry-After": "60"}, json={"error": {"message": "Retry later"}})
        assert key == f"Bearer {backup}"
        return httpx.Response(200, json={
            "id": "chatcmpl-test-official", "model": model,
            "choices": [{"message": {"role": "assistant", "content": "backup reply"}}],
            "usage": {"prompt_tokens": 12, "completion_tokens": 3},
        })

    monkeypatch.setattr(settings, "patrol_enabled", False)
    monkeypatch.setattr(httpx.AsyncClient, "request", official_request)
    with TestClient(app) as client:
        with SessionLocal() as db:
            db.add_all([RelayGroup(slug=slug, name=slug) for slug in (group, other_group)])
            _, group_key = accounting.issue_relay_key(db, credit_limit_usd=10, group_slug=group)
            _, other_key = accounting.issue_relay_key(db, credit_limit_usd=10, group_slug=other_group)
            db.commit()

        response = client.post(
            "/api/v1/admin/relay/channels/official-pool", headers=_admin_headers(),
            json={"provider": "openai", "group_slug": group, "activate": True, "keys": [primary, backup]},
        )
        assert response.status_code == 201, response.text
        primary_id, backup_id = response.json()["channel_ids"]
        with SessionLocal() as db:
            db.get(RelayChannel, primary_id).priority = 1
            db.get(RelayChannel, backup_id).priority = 10
            db.commit()

        payload = {"model": model, "messages": [{"role": "user", "content": "ping"}]}
        denied = client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {other_key}"}, json=payload)
        assert denied.status_code >= 400
        assert not chat_attempts

        response = client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {group_key}"}, json=payload)
        assert response.status_code == 200, response.text
        assert response.headers["x-moliply-channel"] == str(backup_id)
        assert response.json()["choices"][0]["message"]["content"] == "backup reply"
        assert chat_attempts == [f"Bearer {primary}", f"Bearer {backup}"]


def test_batch_channel_import_dedup_round_robin_proxies_and_bulk_ops(monkeypatch) -> None:
    ch_router.reset_router_state()
    with TestClient(app) as client:
        hdrs = _admin_headers()

        # First batch import with duplicate key + custom named key + 2 round-robin proxies
        res = client.post(
            "/api/v1/admin/relay/channels/batch",
            headers=hdrs,
            json={
                "name_prefix": "PoolTest-Anthropic",
                "pool_tag": "pooltest-anth",
                "protocol": "anthropic",
                "auth_type": "api_key",
                "base_url": "https://api.anthropic.com",
                "keys": [
                    "sk-ant-test-key-001",
                    "sk-ant-test-key-001",  # duplicate -> skipped
                    "CustomNodeA|sk-ant-test-key-002",
                    "sk-ant-test-key-003",
                ],
                "proxies": [
                    "http://proxy-a.example.invalid:8080",
                    "http://proxy-b.example.invalid:8080",
                ],
                "group_slug": "official-high-stability",
                "budget_limit_usd": 50.0,
                "daily_budget_usd": 10.0,
            },
        )
        assert res.status_code == 201, res.text
        body = res.json()
        assert body["created_count"] == 3
        assert body["skipped_duplicates"] == 1
        assert body["pool_tag"] == "pooltest-anth"
        names = [c["name"] for c in body["channels"]]
        assert names == ["PoolTest-Anthropic-001", "CustomNodeA", "PoolTest-Anthropic-002"]
        ids = body["channel_ids"]

        # Verify round-robin proxy encryption in DB
        with SessionLocal() as db:
            proxies_saved = [decrypt_text(db.get(RelayChannel, cid).proxy_url_enc) for cid in ids]
            assert proxies_saved == [
                "http://proxy-a.example.invalid:8080",
                "http://proxy-b.example.invalid:8080",
                "http://proxy-a.example.invalid:8080",
            ]

        # Second batch with same prefix seamlessly continues numbering at -003
        res2 = client.post(
            "/api/v1/admin/relay/channels/batch",
            headers=hdrs,
            json={
                "name_prefix": "PoolTest-Anthropic",
                "pool_tag": "pooltest-anth",
                "protocol": "anthropic",
                "auth_type": "api_key",
                "base_url": "https://api.anthropic.com",
                "keys": ["sk-ant-test-key-004"],
            },
        )
        assert res2.status_code == 201
        assert res2.json()["channels"][0]["name"] == "PoolTest-Anthropic-003"
        ids.extend(res2.json()["channel_ids"])

        # Filter by pool_tag
        listed = client.get("/api/v1/admin/relay/channels?pool_tag=pooltest-anth", headers=hdrs)
        assert listed.status_code == 200
        assert len(listed.json()["channels"]) == 4

        # Bulk disable -> bulk enable
        dis = client.post(
            "/api/v1/admin/relay/channels/bulk-action",
            headers=hdrs,
            json={"action": "disable", "pool_tag": "pooltest-anth"},
        )
        assert dis.status_code == 200 and dis.json()["affected"] == 4
        assert all(
            c["status"] == "DISABLED"
            for c in client.get("/api/v1/admin/relay/channels?pool_tag=pooltest-anth", headers=hdrs).json()["channels"]
        )

        en = client.post(
            "/api/v1/admin/relay/channels/bulk-action",
            headers=hdrs,
            json={"action": "enable", "pool_tag": "pooltest-anth"},
        )
        assert en.status_code == 200 and en.json()["affected"] == 4

        # Mark one channel AUTH_EXPIRED and test delete_dead + cleanup
        with SessionLocal() as db:
            dead_ch = db.get(RelayChannel, ids[0])
            dead_ch.status = "AUTH_EXPIRED"
            db.commit()

        cleaned = client.post(
            "/api/v1/admin/relay/channels/bulk-action",
            headers=hdrs,
            json={"action": "delete_dead", "pool_tag": "pooltest-anth"},
        )
        assert cleaned.status_code == 200 and cleaned.json()["affected"] == 1

        rem = client.post(
            "/api/v1/admin/relay/channels/bulk-action",
            headers=hdrs,
            json={"action": "delete", "pool_tag": "pooltest-anth"},
        )
        assert rem.status_code == 200 and rem.json()["affected"] == 3


def test_channel_daily_and_total_budget_caps_failover_and_recover(monkeypatch) -> None:
    ch_router.reset_router_state()
    with TestClient(app) as client:
        with SessionLocal() as db:
            key_row, token = accounting.issue_relay_key(
                db, credit_limit_usd=Decimal("10"), group_slug="pool-budget-grp"
            )
            ch_daily = RelayChannel(
                name="Pool-Budget-Daily",
                pool_tag="budget-test",
                protocol="openai",
                auth_type="api_key",
                base_url="https://api.openai.com/v1",
                api_key_enc=encrypt_text("sk-daily-1"),
                group_slug="pool-budget-grp",
                priority=10,
                daily_budget_usd=Decimal("0.001000"),
                budget_limit_usd=Decimal("1.000000"),
                status="ACTIVE",
            )
            ch_total = RelayChannel(
                name="Pool-Budget-Total",
                pool_tag="budget-test",
                protocol="openai",
                auth_type="api_key",
                base_url="https://api.openai.com/v1",
                api_key_enc=encrypt_text("sk-total-2"),
                group_slug="pool-budget-grp",
                priority=20,
                daily_budget_usd=Decimal("0"),
                budget_limit_usd=Decimal("0.001000"),
                status="ACTIVE",
            )
            db.add_all([ch_daily, ch_total])
            db.commit()
            daily_id, total_id, key_id = ch_daily.id, ch_total.id, key_row.id

        async def _fake_request(self, method, url, headers=None, content=None, **kw):
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                content=json.dumps(
                    {
                        "id": "chatcmpl-1",
                        "model": "gpt-4o",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 1000, "completion_tokens": 500, "total_tokens": 1500},
                    }
                ).encode("utf-8"),
            )

        monkeypatch.setattr(httpx.AsyncClient, "request", _fake_request)

        # 1st call hits priority-10 ch_daily, spends > $0.001, and auto-transitions ch_daily -> DAILY_CAP_REACHED
        r1 = client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json={"model": "gpt-4o", "max_tokens": 64, "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r1.status_code == 200
        assert r1.headers["x-moliply-channel"] == str(daily_id)

        with SessionLocal() as db:
            assert db.get(RelayChannel, daily_id).status == "DAILY_CAP_REACHED"

        # 2nd call automatically fails over to priority-20 ch_total and caps it to QUOTA_EXHAUSTED
        r2 = client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json={"model": "gpt-4o", "max_tokens": 64, "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r2.status_code == 200
        assert r2.headers["x-moliply-channel"] == str(total_id)

        with SessionLocal() as db:
            assert db.get(RelayChannel, total_id).status == "QUOTA_EXHAUSTED"
            # Simulate UTC midnight rollover for ch_daily
            c1 = db.get(RelayChannel, daily_id)
            c1.daily_budget_date = "2020-01-01"
            db.commit()

        # 3rd call auto-recovers ch_daily on new UTC day while ch_total stays QUOTA_EXHAUSTED
        r3 = client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json={"model": "gpt-4o", "max_tokens": 64, "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r3.status_code == 200
        assert r3.headers["x-moliply-channel"] == str(daily_id)

        # Cleanup
        with SessionLocal() as db:
            db.query(RelayChannel).filter(RelayChannel.id.in_([daily_id, total_id])).delete(synchronize_session=False)
            db.commit()


def test_ratelimit_header_watermark_spills_over_throttled_sticky_channel(monkeypatch) -> None:
    init_db()
    ch_router.reset_router_state()
    with SessionLocal() as db:
        ch_a = RelayChannel(
            name="WM-Node-A",
            protocol="anthropic",
            auth_type="api_key",
            base_url="https://api.anthropic.com",
            api_key_enc=encrypt_text("sk-wm-a"),
            group_slug="wm-test-grp",
            priority=10,
            weight=100,
            sticky_ttl_seconds=300,
            status="ACTIVE",
        )
        ch_b = RelayChannel(
            name="WM-Node-B",
            protocol="anthropic",
            auth_type="api_key",
            base_url="https://api.anthropic.com",
            api_key_enc=encrypt_text("sk-wm-b"),
            group_slug="wm-test-grp",
            priority=10,
            weight=100,
            sticky_ttl_seconds=300,
            status="ACTIVE",
        )
        db.add_all([ch_a, ch_b])
        db.commit()
        id_a, id_b = ch_a.id, ch_b.id
        monkeypatch.setattr(ch_router.random, "choices", lambda choices, **_: [next((ch for ch in choices if ch.id == id_a), choices[0])])

        try:
            # Bind session stickiness onto ch_a
            skey = state_store.sticky_key("wm-test-grp", "u1", "claude-sonnet-4-20250514", "sess123")
            state_store.set_sticky(skey, id_a, 300)

            picked1 = ch_router.select_channel_with_slot(
                db,
                protocol="anthropic",
                model="claude-sonnet-4-20250514",
                api_key_id=1,
                user_scope="u1",
                group_slug="wm-test-grp",
                session_fp="sess123",
                req_id="r1",
            )
            assert picked1 is not None and picked1[0].id == id_a
            ch_router.release_channel_slot(id_a, picked1[1])

            # Upstream reports 0 remaining tokens on ch_a -> watermark drops to 0.05
            factor = ch_router.record_upstream_ratelimit_headers(
                id_a,
                {
                    "anthropic-ratelimit-tokens-remaining": "0",
                    "anthropic-ratelimit-tokens-limit": "80000",
                },
            )
            assert factor == 0.05

            # Next request in the same session spills over to healthy ch_b before hitting 429
            picked2 = ch_router.select_channel_with_slot(
                db,
                protocol="anthropic",
                model="claude-sonnet-4-20250514",
                api_key_id=1,
                user_scope="u1",
                group_slug="wm-test-grp",
                session_fp="sess123",
                req_id="r2",
            )
            assert picked2 is not None and picked2[0].id == id_b
            ch_router.release_channel_slot(id_b, picked2[1])
        finally:
            db.query(RelayChannel).filter(RelayChannel.id.in_([id_a, id_b])).delete(synchronize_session=False)
            db.commit()


def test_nonfinite_ratelimit_headers_do_not_break_routing():
    assert ch_router.record_upstream_ratelimit_headers(99, {
        "x-ratelimit-remaining-requests": "inf",
        "x-ratelimit-limit-requests": "100",
        "x-ratelimit-remaining-tokens": "5",
        "x-ratelimit-limit-tokens": "100",
    }) == 0.20


def test_probe_does_not_enable_a_manually_disabled_channel(monkeypatch):
    init_db()
    with SessionLocal() as db:
        channel = RelayChannel(
            name="paused-probe-fixture", protocol="openai", status="DISABLED",
            base_url="https://provider.invalid/v1", api_key_enc=encrypt_text("test-credential"),
        )
        db.add(channel)
        db.commit()
        channel_id = channel.id

    async def probe(self, url, **kwargs):
        return httpx.Response(200, json={"data": []})

    monkeypatch.setattr(httpx.AsyncClient, "get", probe)
    result = asyncio.run(patrol.probe_single_channel(SessionLocal, channel_id))
    assert result["ok"] is True
    assert result["status"] == "DISABLED"
    with SessionLocal() as db:
        assert db.get(RelayChannel, channel_id).status == "DISABLED"


def test_gcp_service_account_jwt_exchange_single_flight(monkeypatch) -> None:
    ch_router.reset_router_state()
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_priv = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    pub_key = private_key.public_key()

    sa_creds = {
        "type": "service_account",
        "client_email": "vertex-relay@test-project.iam.gserviceaccount.com",
        "private_key": pem_priv,
        "token_uri": "https://oauth2.googleapis.com/token",
    }

    exchange_calls = 0

    async def _fake_post(self, url, data=None, **kw):
        nonlocal exchange_calls
        exchange_calls += 1
        await asyncio.sleep(0.02)
        assert url == "https://oauth2.googleapis.com/token"
        assert data["grant_type"] == "urn:ietf:params:oauth:grant-type:jwt-bearer"
        decoded = jwt.decode(
            data["assertion"],
            pub_key,
            algorithms=["RS256"],
            audience="https://oauth2.googleapis.com/token",
        )
        assert decoded["iss"] == "vertex-relay@test-project.iam.gserviceaccount.com"
        return httpx.Response(200, json={"access_token": "ya29.gcp-vertex-live-token", "expires_in": 3600})

    monkeypatch.setattr(httpx.AsyncClient, "post", _fake_post)

    with SessionLocal() as db:
        ch = RelayChannel(
            name="GCP-Vertex-SA-Test",
            protocol="gemini",
            auth_type="gcp_service_account",
            base_url="https://us-central1-aiplatform.googleapis.com/v1beta1",
            credentials_enc=encrypt_text(json.dumps(sa_creds)),
            status="ACTIVE",
        )
        db.add(ch)
        db.commit()
        cid = ch.id

    async def _run_concurrent_resolves():
        async def _worker():
            with SessionLocal() as sdb:
                row = sdb.get(RelayChannel, cid)
                return await credentials.resolve_channel_credential(sdb, row)

        return await asyncio.gather(*(_worker() for _ in range(8)))

    try:
        resolved_list = asyncio.run(_run_concurrent_resolves())
        assert len(resolved_list) == 8
        assert all(r.secret == "ya29.gcp-vertex-live-token" and r.auth_scheme == "bearer" for r in resolved_list)
        # Single-flight distributed + async lock ensures exactly 1 upstream token exchange
        assert exchange_calls == 1
    finally:
        with SessionLocal() as db:
            db.query(RelayChannel).filter(RelayChannel.id == cid).delete(synchronize_session=False)
            db.commit()


def test_least_inflight_load_aware_routing_and_client_eviction() -> None:
    from app.engine import adapters

    ch_router.reset_router_state()
    with SessionLocal() as db:
        ch_busy = RelayChannel(
            name="Load-Busy-Node",
            protocol="openai",
            auth_type="api_key",
            base_url="https://api.openai.com/v1",
            api_key_enc=encrypt_text("sk-busy"),
            group_slug="load-test-grp",
            priority=10,
            weight=100,
            max_concurrency=20,
            sticky_ttl_seconds=0,
            status="ACTIVE",
        )
        ch_idle = RelayChannel(
            name="Load-Idle-Node",
            protocol="openai",
            auth_type="api_key",
            base_url="https://api.openai.com/v1",
            api_key_enc=encrypt_text("sk-idle"),
            group_slug="load-test-grp",
            priority=10,
            weight=100,
            max_concurrency=20,
            sticky_ttl_seconds=0,
            status="ACTIVE",
        )
        db.add_all([ch_busy, ch_idle])
        db.commit()
        busy_id, idle_id = ch_busy.id, ch_idle.id

        try:
            # Occupy 19/20 slots on ch_busy; ch_idle remains at 0/20
            for idx in range(19):
                assert state_store.acquire_slot(f"ch:{busy_id}", f"inflight-{idx}", 20, lease_seconds=60)

            idle_picks = 0
            for idx in range(40):
                picked = ch_router.select_channel_with_slot(
                    db,
                    protocol="openai",
                    model="gpt-4o",
                    api_key_id=1,
                    group_slug="load-test-grp",
                    session_fp=f"new-sess-{idx}",
                    req_id=f"pick-{idx}",
                )
                assert picked is not None
                if picked[0].id == idle_id:
                    idle_picks += 1
                ch_router.release_channel_slot(picked[0].id, picked[1])

            # Idle node (weight 1.0x) must receive the clear majority over 95%-loaded node (weight ~0.28x)
            assert idle_picks >= 24

            # Verify HTTP client cache eviction on channel deletion/proxy rotation
            _ = adapters.get_upstream_client(idle_id, "http://proxy1.example.invalid:8080")
            assert any(k[0] == idle_id for k in adapters._CLIENTS)
            adapters.evict_upstream_client(idle_id)
            assert not any(k[0] == idle_id for k in adapters._CLIENTS)
        finally:
            db.query(RelayChannel).filter(RelayChannel.id.in_([busy_id, idle_id])).delete(synchronize_session=False)
            db.commit()


def test_wise_reference_triggers_ops_alert_and_admin_console_renders(monkeypatch) -> None:
    from app import billing_routes
    from app.crypto import hash_password
    from app.models import RelayUser

    alerts_fired: list[str] = []

    def _capture_alert(title: str, body: str, **kw):
        alerts_fired.append(f"{title}:{body}")
        return {"sent": True}

    monkeypatch.setattr(billing_routes, "send_ops_alert", _capture_alert)

    with TestClient(app) as client:
        admin_hdrs = _admin_headers()
        # Verify decluttered admin HTML renders cleanly with intake drawer and billing review sections
        admin_page = client.get("/admin")
        assert admin_page.status_code == 200
        html = admin_page.text
        assert 'id="channel-intake-drawer"' in html
        assert 'id="badge-tab-billing"' in html
        assert 'id="wise-order-review"' in html

        # Enable Wise link via admin API, create Wise order, submit reference -> verify ops alert fires
        client.post(
            "/api/v1/admin/relay/payment-settings/wise",
            headers=admin_hdrs,
            json={"link": "https://wise.com/pay/business/moliplytest", "fixed_amount_usd": ""},
        )
        try:
            email = "wise-buyer@example.com"
            with SessionLocal() as db:
                if not db.query(RelayUser).filter_by(email=email).first():
                    db.add(RelayUser(email=email, password_hash=hash_password("pass123456"), status="ACTIVE"))
                    db.commit()
            utok, _ = create_jwt(email, role="user", ttl_seconds=3600)
            uhdrs = {"Authorization": f"Bearer {utok}"}

            created = client.post(
                "/api/v1/billing/orders",
                headers=uhdrs,
                json={"amount_usd": 25.0, "payment_method": "wise"},
            )
            assert created.status_code == 201, created.text
            order_no = created.json()["order_no"]
            assert "wise.com/pay/business/moliplytest?amount=25.00" in created.json()["checkout_url"]

            submitted = client.post(
                f"/api/v1/billing/orders/{order_no}/wise-reference",
                headers=uhdrs,
                json={"reference": "P9988776655"},
            )
            assert submitted.status_code == 200, submitted.text
            assert any("Wise 充值待核销提醒" in a and "P9988776655" in a for a in alerts_fired)
        finally:
            client.post(
                "/api/v1/admin/relay/payment-settings/wise",
                headers=admin_hdrs,
                json={"link": "", "fixed_amount_usd": ""},
            )


def test_pool_ewma_latency_routing_subkey_cooldown_exp_backoff_and_pool_alerts(monkeypatch) -> None:
    import asyncio
    import json as _json
    from app.engine import adapters, credentials, patrol, router as ch_router
    from app.engine.state_store import state_store
    from app.models import RelayChannel, utcnow

    state_store.reset_all()

    with SessionLocal() as db:
        ch_fast = RelayChannel(
            name="pool-ewma-fast",
            protocol="openai",
            auth_type="api_key",
            base_url="https://fast.invalid/v1",
            api_key_enc=encrypt_text("sk-fast"),
            group_slug="ewma-grp",
            priority=10,
            weight=10,
            max_concurrency=20,
            sticky_ttl_seconds=0,
            status="ACTIVE",
        )
        ch_slow = RelayChannel(
            name="pool-ewma-slow",
            protocol="openai",
            auth_type="api_key",
            base_url="https://slow.invalid/v1",
            api_key_enc=encrypt_text("sk-slow"),
            group_slug="ewma-grp",
            priority=10,
            weight=10,
            max_concurrency=20,
            sticky_ttl_seconds=0,
            status="ACTIVE",
            credentials_enc=encrypt_text(_json.dumps({
                "sub_keys": [
                    {"id": "sub:k1", "api_key": "sk-sub-1", "account_id": "acct-1"},
                    {"id": "sub:k2", "api_key": "sk-sub-2", "account_id": "acct-2"},
                ]
            })),
        )
        db.add_all([ch_fast, ch_slow])
        db.commit()
        db.refresh(ch_fast)
        db.refresh(ch_slow)
        fast_id, slow_id = ch_fast.id, ch_slow.id

        try:
            # 1. EWMA telemetry: slow/error-prone channel gets low score and sheds traffic to fast peer
            for _ in range(8):
                state_store.record_channel_telemetry(fast_id, ttft_ms=250.0, ok=True)
                state_store.record_channel_telemetry(slow_id, ttft_ms=12000.0, ok=False)
            scores = state_store.get_channel_health_scores_batch([fast_id, slow_id])
            assert scores[fast_id] == 1.0
            assert scores[slow_id] <= 0.25

            fast_picks = 0
            for i in range(40):
                p = ch_router.select_channel_with_slot(
                    db, protocol="openai", model="gpt-4o", api_key_id=1,
                    group_slug="ewma-grp", session_fp=f"ewma-{i}", req_id=f"ewma-r-{i}",
                )
                assert p is not None
                if p[0].id == fast_id:
                    fast_picks += 1
                ch_router.release_channel_slot(p[0].id, p[1])
            assert fast_picks >= 26

            # 2. Per-subkey cooldown automatically quarantines failing sub-key and rotates to healthy sibling
            state_store.set_subkey_cooldown(slow_id, "sub:k1", ttl_seconds=60)
            resolved = asyncio.run(credentials.resolve_channel_credential(db, ch_slow, preferred_credential_id="sub:k1"))
            assert resolved.credential_id == "sub:k2" and resolved.secret == "sk-sub-2"

            # 3. Capped exponential backoff on repeated failures
            ch_slow.consecutive_failures = 5
            db.add(ch_slow)
            db.commit()
            ch_router.record_channel_failure(db, slow_id, reason="http_503")
            db.refresh(ch_slow)
            assert ch_slow.status == "CIRCUIT_OPEN"
            assert ch_slow.cooldown_until is not None
            cd_secs = (ch_slow.cooldown_until - utcnow()).total_seconds()
            assert cd_secs >= 200  # Exponential backoff >> base 60s!

            # 4. Pool low-capacity / depletion early warning
            alerts = []
            monkeypatch.setattr(patrol, "send_ops_alert", lambda title, msg, **kw: alerts.append((title, msg, kw)))
            ch_fast.status = "CIRCUIT_OPEN"
            db.add(ch_fast)
            db.commit()
            low = patrol.evaluate_pool_health(db, notify=True)
            assert any(x["group_slug"] == "ewma-grp" and x["healthy"] == 0 for x in low)
            assert any("耗尽" in a[0] for a in alerts)

            # 5. Graceful async HTTP client close on eviction + lock cleanup
            async def _check_close():
                cli = adapters.get_upstream_client(fast_id, None)
                assert not cli.is_closed
                adapters.evict_upstream_client(fast_id)
                await asyncio.sleep(0.05)
                assert cli.is_closed

            asyncio.run(_check_close())
            _ = credentials._lock_for_channel(fast_id)
            credentials.cleanup_channel_lock(fast_id)
            assert fast_id not in credentials._REFRESH_LOCKS
        finally:
            db.query(RelayChannel).filter(RelayChannel.id.in_([fast_id, slow_id])).delete(synchronize_session=False)
            db.commit()
