"""Tests for native `account_pool` channel type, proxy 1:N binding, intra-channel failover, and state machine."""

from __future__ import annotations

from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from app.crypto import create_jwt
from app.database import SessionLocal
from app.main import app
from app.models import RelayChannel, RelayPoolAccount


def _admin_headers() -> dict[str, str]:
    tok, _ = create_jwt("test-admin", role="admin")
    return {"Authorization": f"Bearer {tok}"}


def test_account_pool_channel_crud_and_proxy_auto_assign():
    with TestClient(app) as client:
        hdrs = _admin_headers()

        # 1. Create an isolated proxy node (1 Proxy : 2 Accounts)
        r_px = client.post(
            "/api/v1/admin/relay/pool/proxies",
            headers=hdrs,
            json={"name": "jp-res-01", "proxy_url": "http://127.0.0.1:18080", "max_accounts": 2},
        )
        assert r_px.status_code == 200, r_px.text
        proxy_id = r_px.json()["id"]

        # 2. Create an `account_pool` channel without needing a single api_key
        r_ch = client.post(
            "/api/v1/admin/relay/channels",
            headers=hdrs,
            json={
                "name": "OpenAI-Sub-Pool",
                "protocol": "openai",
                "auth_type": "account_pool",
                "base_url": "https://api.openai.com/v1",
                "models": ["gpt-4o", "gpt-4o-mini"],
                "group_slug": "default",
                "weight": 10,
                "priority": 1,
            },
        )
        assert r_ch.status_code == 201, r_ch.text
        ch_id = r_ch.json()["channel"]["id"]
        assert r_ch.json()["channel"]["auth_type"] == "account_pool"

        # 3. Batch add 3 accounts -> first 2 auto-bind to jp-res-01, 3rd falls back to direct
        r_add = client.post(
            f"/api/v1/admin/relay/channels/{ch_id}/pool/accounts",
            headers=hdrs,
            json={
                "lines": [
                    "acct-a|sk-pool-token-a",
                    "acct-b|sk-pool-token-b",
                    "acct-c|sk-pool-token-c",
                ],
                "auto_assign_proxy": True,
                "max_concurrency": 2,
            },
        )
        assert r_add.status_code == 200, r_add.text
        body = r_add.json()
        assert body["added"] == 3
        assert body["stats"]["active"] == 3
        bound_to_proxy = [a for a in body["accounts"] if a["proxy_id"] == proxy_id]
        assert len(bound_to_proxy) == 2

        # 4. Channel list exposes live pool_stats
        r_list = client.get("/api/v1/admin/relay/channels", headers=hdrs)
        assert r_list.status_code == 200
        ch_item = next(c for c in r_list.json()["channels"] if c["id"] == ch_id)
        assert ch_item["pool_stats"]["active"] == 3
        assert ch_item["pool_stats"]["total"] == 3


def test_account_pool_intra_channel_failover_on_401_and_429():
    with TestClient(app) as client:
        hdrs = _admin_headers()

        # Mint a test API key
        r_key = client.post(
            "/api/v1/admin/relay/keys",
            headers=hdrs,
            json={"label": "pool-failover-test", "owner_email": "pooltest@example.com", "credit_limit_usd": 10.0, "delivery_mode": "new_key"},
        )
        assert r_key.status_code == 201, r_key.text
        user_api_key = r_key.json()["plaintext_key"]

        # Disable any pre-existing default openai channels so traffic hits our new account_pool channel
        with SessionLocal() as db:
            for ch in db.query(RelayChannel).filter(RelayChannel.protocol == "openai").all():
                ch.status = "DISABLED"
            db.commit()

        r_ch = client.post(
            "/api/v1/admin/relay/channels",
            headers=hdrs,
            json={
                "name": "Failover-Pool-Ch",
                "protocol": "openai",
                "auth_type": "account_pool",
                "base_url": "https://api.openai.com/v1",
                "models": ["gpt-4o-mini"],
                "group_slug": "default",
                "priority": 1,
            },
        )
        assert r_ch.status_code == 201, r_ch.text
        ch_id = r_ch.json()["channel"]["id"]

        r_add = client.post(
            f"/api/v1/admin/relay/channels/{ch_id}/pool/accounts",
            headers=hdrs,
            json={
                "lines": [
                    "bad-401|sk-dead-401",
                    "rate-429|sk-limit-429",
                    "good-200|sk-healthy-200",
                ],
                "auto_assign_proxy": False,
            },
        )
        assert r_add.status_code == 200

        seen_tokens: list[str] = []

        async def fake_request(self, method, url, headers=None, content=None, **kwargs):
            auth = (headers or {}).get("Authorization", "")
            seen_tokens.append(auth)
            req = httpx.Request(method, url)
            if "sk-dead-401" in auth:
                return httpx.Response(401, json={"error": {"message": "invalid key"}}, request=req)
            if "sk-limit-429" in auth:
                return httpx.Response(429, headers={"Retry-After": "90"}, json={"error": {"message": "rate limit"}}, request=req)
            return httpx.Response(
                200,
                json={
                    "id": "chatcmpl-pool-ok",
                    "object": "chat.completion",
                    "model": "gpt-4o-mini",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok-from-pool"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                },
                request=req,
            )

        with patch.object(httpx.AsyncClient, "request", new=fake_request):
            resp = client.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {user_api_key}"},
                json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}], "stream": False},
            )

        assert resp.status_code == 200, resp.text
        assert resp.json()["choices"][0]["message"]["content"] == "ok-from-pool"
        assert resp.headers.get("x-moliply-pool-account") is not None

        # Verify failed accounts transitioned to BANNED / COOLDOWN automatically
        with SessionLocal() as db:
            accts = {a.label: a for a in db.query(RelayPoolAccount).filter(RelayPoolAccount.channel_id == ch_id).all()}
            if any("sk-dead-401" in t for t in seen_tokens):
                assert accts["bad-401"].status == "BANNED"
            if any("sk-limit-429" in t for t in seen_tokens):
                assert accts["rate-429"].status == "COOLDOWN"
                assert accts["rate-429"].cooldown_until is not None
            assert accts["good-200"].status == "ACTIVE"
