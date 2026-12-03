"""End-to-end verification tests for standalone MOLIPLY.COM AI Relay (moliply-relay)."""

from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from app.config import settings
from app.main import app


def test_standalone_portal_pricing_auth_and_internal_bridge(monkeypatch) -> None:
    monkeypatch.setattr(settings, "epay_checkout_enabled", True)
    with TestClient(app) as client:
        # 1. Solais Ice-Blue Portal HTML + Deep-link /models & /workspace + Static Character Assets
        home = client.get("/")
        assert home.status_code == 200
        assert "The future is multi-model" in home.text
        assert "#E6F4F9" in home.text
        assert "Instrument+Serif" in home.text
        assert "/static/characters/claude.webp" in home.text
        assert client.get("/models").status_code == 200
        assert client.get("/workspace").status_code == 200

        for fname in ["claude.webp", "gpt.webp", "gemini.webp", "deepseek.webp", "grok.webp", "hero-banner.webp"]:
            img = client.get(f"/static/characters/{fname}")
            assert img.status_code == 200, fname
            assert len(img.content) > 10_000

        # 2. Health, Metrics, and Public Pricing Directory (29+ 2026 Frontier Models, 15 Featured on Home)
        assert client.get("/healthz").json()["ok"] is True
        assert "moliply_relay_channels_active" in client.get("/metrics").text
        pr = client.get("/v1/pricing").json()
        assert len(pr["models"]) >= 28
        model_ids = {m["model"] for m in pr["models"]}
        assert {"claude-opus-5-5", "gpt-6.2-astra", "gemini-4-carbon", "deepseek-v4-pro", "grok-4.7"}.issubset(model_ids)
        featured = [m for m in pr["models"] if m.get("featured")]
        assert len(featured) == 15
        assert any(m["avatar"].endswith("claude.webp") for m in pr["models"])

        # 3. User Registration (6-char password + validation + login + re-register auto-login) -> Workspace Create Key -> Activity
        bad_pw = client.post("/api/v1/auth/register", json={"email": "a@b.com", "password": "123"})
        assert bad_pw.status_code == 400
        assert isinstance(bad_pw.json()["detail"], str)

        email = f"builder-{uuid.uuid4().hex[:8]}@example.com"
        reg = client.post("/api/v1/auth/register", json={"email": email, "password": "123456"})
        assert reg.status_code == 201, reg.text
        jwt_tok = reg.json()["token"]
        auth_h = {"Authorization": f"Bearer {jwt_tok}"}

        # Re-submitting register with same email + matching password logs in seamlessly; wrong password -> 409 string detail
        reg_same = client.post("/api/v1/auth/register", json={"email": email, "password": "123456"})
        assert reg_same.status_code == 201 and "token" in reg_same.json()
        reg_wrong = client.post("/api/v1/auth/register", json={"email": email, "password": "wrongpassword"})
        assert reg_wrong.status_code == 409 and isinstance(reg_wrong.json()["detail"], str)

        lg = client.post("/api/v1/auth/login", json={"email": email, "password": "123456"})
        assert lg.status_code == 200 and lg.json()["email"] == email

        ck = client.post("/api/v1/auth/my-relay-keys/create", headers=auth_h, json={"label": "CI Workspace Key", "rpm_limit": 90})
        assert ck.status_code == 201, ck.text
        assert ck.json()["plaintext_key"].startswith("sk-moliply-")

        act = client.get("/api/v1/workspace/activity?range=30d", headers=auth_h)
        assert act.status_code == 200, act.text
        act_j = act.json()
        assert act_j["active_keys_count"] == 1
        assert act_j["requests"] == 0
        assert "total_spend_usd" in act_j

        # 3b. In-site Multi-Rail Billing (WeChat / Alipay / Bank Card USD / USDT)
        bm = client.get("/api/v1/billing/methods")
        assert bm.status_code == 200
        m_ids = {m["id"] for m in bm.json()["methods"]}
        assert {"wechat", "alipay", "stripe_card", "usdt"}.issubset(m_ids)

        ord_r = client.post("/api/v1/billing/orders", headers=auth_h, json={"amount_usd": 20.0, "payment_method": "wechat"})
        assert ord_r.status_code == 201, ord_r.text
        order_no = ord_r.json()["order_no"]
        assert ord_r.json()["currency"] == "CNY"
        assert ord_r.json()["status"] == "PENDING"

        adm = client.post("/api/v1/admin/login", json={"username": settings.admin_username, "password": settings.admin_password})
        assert adm.status_code == 200
        paid = client.post(
            f"/api/v1/admin/billing/orders/{order_no}/mark-paid",
            headers={"Authorization": f"Bearer {adm.json()['token']}"},
        )
        assert paid.status_code == 200
        assert paid.json()["status"] == "PAID"

        act_after = client.get("/api/v1/workspace/activity?range=30d", headers=auth_h).json()
        assert act_after["balance_usd"] == 20.0

        # 4. Storefront Internal Bridge (moliply.shop -> moliply.com) mint + revoke
        mint = client.post(
            "/internal/keys/mint",
            headers={"X-Relay-Internal-Secret": settings.relay_internal_secret},
            json={"credit_limit_usd": 20.0, "label": "Shop Order", "owner_email": "alice@example.com", "order_no": "ORD-COM-001"},
        )
        assert mint.status_code == 201, mint.text
        key = mint.json()["plaintext_key"]
        assert key.startswith("sk-moliply-")
        assert "https://moliply.com" in mint.json()["delivery_text"]

        usage = client.get("/v1/me/usage", headers={"Authorization": f"Bearer {key}"})
        assert usage.status_code == 200
        assert usage.json()["credit_limit_usd"] == 20.0

        rev = client.post(
            "/internal/keys/revoke-by-order/ORD-COM-001",
            headers={"X-Relay-Internal-Secret": settings.relay_internal_secret},
        )
        assert rev.status_code == 200
        assert rev.json()["revoked_count"] == 1
        assert client.get("/v1/me/usage", headers={"Authorization": f"Bearer {key}"}).status_code == 401
