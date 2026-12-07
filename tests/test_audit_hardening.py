"""Tests for P0/P1 audit hardening: idempotency, duplicate hosting guard, quota header parsing, anti-distillation, margin safety."""

from __future__ import annotations

from decimal import Decimal

from fastapi.testclient import TestClient

from app.crypto import create_jwt, hash_password
from app.database import SessionLocal
from app.engine import account_pool, patrol, risk
from app.main import app
from app.models import RelayModelPrice, RelayPoolAccount, RelayUser


def _user_headers(email: str = "hardening@example.com") -> dict[str, str]:
    with SessionLocal() as db:
        if db.query(RelayUser).filter(RelayUser.email == email).first() is None:
            db.add(RelayUser(email=email, password_hash=hash_password("TestPass123!")))
            db.commit()
    tok, _ = create_jwt(email, role="user")
    return {"Authorization": f"Bearer {tok}"}


def test_duplicate_hosting_guard_and_idempotent_provider_settlement():
    with TestClient(app) as client:
        hdrs = _user_headers("dupguard@example.com")

        # 1. Import token once -> added=1
        r1 = client.post(
            "/api/v1/provider/accounts/import",
            headers=hdrs,
            json={"provider_type": "codex", "lines": ["same@mail.com|sk-dup-1"], "exchange_refresh_token": False},
        )
        assert r1.status_code == 200 and r1.json()["added"] == 1

        # 2. Import same email again -> rejected as duplicate
        r2 = client.post(
            "/api/v1/provider/accounts/import",
            headers=hdrs,
            json={"provider_type": "codex", "lines": ["same@mail.com|sk-dup-2"], "exchange_refresh_token": False},
        )
        assert r2.status_code == 200 and r2.json()["added"] == 0 and len(r2.json()["errors"]) == 1

        # 3. Idempotent provider settlement: calling twice with same request_id credits only once
        with SessionLocal() as db:
            acct = db.query(RelayPoolAccount).filter(RelayPoolAccount.owner_email == "dupguard@example.com").first()
            s1 = account_pool.settle_provider_earning(db, acct.id, request_id="req-idem-1", model="gpt-4o", retail_usd=Decimal("10.00"))
            s2 = account_pool.settle_provider_earning(db, acct.id, request_id="req-idem-1", model="gpt-4o", retail_usd=Decimal("10.00"))
            assert s1 == Decimal("7.000000")
            assert s2 == Decimal("0")

            # 4. Real ratelimit header updates window_5h_remaining_pct dynamically
            account_pool.update_account_window_from_headers(
                db, acct.id, {"anthropic-ratelimit-tokens-remaining": "3000", "anthropic-ratelimit-tokens-limit": "10000"}
            )
            db.refresh(acct)
            assert acct.window_5h_remaining_pct == 30


def test_zero_retention_anti_distillation_guard_and_margin_safety():
    payload = b'{"model":"gpt-4o","messages":[{"role":"user","content":"distill template"}]}'
    for _ in range(3):
        res = risk.check_in_memory_distillation_guard(
            key_id=999, owner_email="bot@example.com", raw_body=payload, model="gpt-4o", threshold_per_min=3,
        )
        assert res.allowed is True
    blocked = risk.check_in_memory_distillation_guard(
        key_id=999, owner_email="bot@example.com", raw_body=payload, model="gpt-4o", threshold_per_min=3,
    )
    assert blocked.allowed is False and blocked.status_code == 429

    with SessionLocal() as db:
        db.merge(RelayModelPrice(
            model_pattern="test-inverted-model",
            protocol="openai",
            input_per_1m=Decimal("1.0"),
            output_per_1m=Decimal("2.0"),
            retail_multiplier=Decimal("0.5000"),
            active=True,
        ))
        db.commit()
        flagged = patrol.check_pricing_margin_safety(db, notify=False)
        assert any(f["model"] == "test-inverted-model" for f in flagged)


def test_model_fallback_chain_and_admin_audit_logs():
    from unittest.mock import patch
    import httpx
    from app.models import RelayApiKey, RelayChannel

    with TestClient(app) as client:
        a_tok, _ = create_jwt("test-admin", role="admin")
        a_hdrs = {"Authorization": f"Bearer {a_tok}"}

        # Ensure only a channel supporting `gpt-4o-mini` is active for openai
        with SessionLocal() as db:
            for ch in db.query(RelayChannel).filter(RelayChannel.protocol == "openai").all():
                ch.status = "DISABLED"
            db.commit()

        r_ch = client.post(
            "/api/v1/admin/relay/channels",
            headers=a_hdrs,
            json={
                "name": "Fallback-Target-Mini",
                "protocol": "openai",
                "auth_type": "api_key",
                "base_url": "https://api.openai.com/v1",
                "api_key": "sk-fallback-ok",
                "models": ["gpt-4o-mini"],
                "group_slug": "default",
                "priority": 1,
            },
        )
        assert r_ch.status_code == 201

        r_key = client.post(
            "/api/v1/admin/relay/keys",
            headers=a_hdrs,
            json={"label": "fb-key", "owner_email": "fb@example.com", "credit_limit_usd": 10.0, "delivery_mode": "new_key"},
        )
        assert r_key.status_code == 201
        key_id = r_key.json()["key"]["id"]
        plain_key = r_key.json()["plaintext_key"]

        with SessionLocal() as db:
            k = db.get(RelayApiKey, key_id)
            k.fallback_models_json = ["gpt-4o-mini"]
            db.commit()

        seen_model: list[str] = []

        async def fake_req(self, method, url, headers=None, content=None, **kwargs):
            import json
            seen_model.append(json.loads(content)["model"])
            return httpx.Response(
                200,
                json={
                    "id": "chatcmpl-fb",
                    "object": "chat.completion",
                    "model": "gpt-4o-mini",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "from-fallback"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10},
                },
                request=httpx.Request(method, url),
            )

        with patch.object(httpx.AsyncClient, "request", new=fake_req):
            resp = client.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {plain_key}"},
                json={"model": "gpt-unavailable-primary", "messages": [{"role": "user", "content": "hi"}], "stream": False},
            )
        assert resp.status_code == 200, resp.text
        assert seen_model == ["gpt-4o-mini"]

        r_audit = client.get("/api/v1/admin/relay/audit-logs", headers=a_hdrs)
        assert r_audit.status_code == 200 and "logs" in r_audit.json()

        # Verify user-facing fallback_models update + monthly invoice + /metrics pool gauges
        u_hdrs = _user_headers("fb@example.com")
        r_upd = client.patch(
            f"/api/v1/auth/my-relay-keys/{key_id}",
            headers=u_hdrs,
            json={"fallback_models": ["gpt-4o-mini", "gpt-4o"]},
        )
        assert r_upd.status_code == 200
        assert r_upd.json()["key"]["fallback_models"] == ["gpt-4o-mini", "gpt-4o"]

        r_inv = client.get("/api/v1/billing/monthly-invoice", headers=u_hdrs)
        assert r_inv.status_code == 200
        inv = r_inv.json()
        assert inv["invoice_no"].startswith("INV-")
        assert inv["total_requests"] >= 1

        r_met = client.get("/metrics")
        assert r_met.status_code == 200 and "moliply_pool_accounts_active" in r_met.text


def test_perf_gzip_caching_and_plain_403_probe() -> None:
    """Verify selective GZip compression, cached admin/transparency delivery, and smart 403 classification."""
    from app.engine.account_pool import _classify_probe_403

    st_direct, msg_direct = _classify_probe_403("<html>Attention Required! Cloudflare</html>", has_proxy=False)
    assert st_direct == "COOLDOWN" and "直连" in msg_direct

    st_ban, msg_ban = _classify_probe_403('{"error":{"code":"account_deactivated","message":"Account deactivated"}}', has_proxy=True)
    assert st_ban == "BANNED" and "停用" in msg_ban

    with TestClient(app) as client:
        r_gz = client.get("/admin", headers={"Accept-Encoding": "gzip"})
        assert r_gz.status_code == 200
        assert r_gz.headers.get("content-encoding") == "gzip"
        assert "1 分钟看懂后台" in r_gz.text
        assert "一键并发探活全部" in r_gz.text

        r_tr1 = client.get("/api/v1/transparency")
        r_tr2 = client.get("/api/v1/transparency")
        assert r_tr1.status_code == 200 and r_tr2.status_code == 200
        assert r_tr2.json()["zero_content_retention"] is True


def test_provider_proxy_ssrf_blocked() -> None:
    """Untrusted user-supplied proxies must reject loopback, private, and metadata targets."""
    import pytest
    from app.engine.account_pool import validate_public_proxy_url

    for bad_url in (
        "http://127.0.0.1:6379",
        "http://localhost:8090",
        "http://169.254.169.254/latest/meta-data/",
        "socks5://10.0.0.5:1080",
        "http://redis:6379",
        "http://192.168.1.1:8080",
    ):
        with pytest.raises(ValueError):
            validate_public_proxy_url(bad_url)

    # Public IP literal must pass validation cleanly
    validate_public_proxy_url("http://user:pass@1.1.1.1:8080")
    validate_public_proxy_url("socks5://8.8.8.8:1080")

    with TestClient(app) as client:
        with SessionLocal() as db:
            db.add(RelayUser(email="ssrf@example.com", password_hash="x"))
            db.commit()
        hdrs = _user_headers("ssrf@example.com")
        r = client.post(
            "/api/v1/provider/proxies",
            headers=hdrs,
            json={"name": "evil", "proxy_url": "http://127.0.0.1:6379", "skip_probe": True},
        )
        assert r.status_code == 422
