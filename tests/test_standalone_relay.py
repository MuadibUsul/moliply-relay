"""End-to-end verification tests for standalone MOLIPLY.COM AI Relay (`e:\Codes\moliply-relay`)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.config import settings
from app.main import app


def test_standalone_portal_pricing_auth_and_internal_bridge() -> None:
    with TestClient(app) as client:
        # 1. Illoca + Gijinka Portal HTML + Static Character Assets
        home = client.get("/")
        assert home.status_code == 200
        assert "MOLIPLY" in home.text
        assert "#FDF2DE" in home.text
        assert "/static/characters/moliply-architect.jpg" in home.text

        for fname in ["claude-gijinka.jpg", "chatgpt-gijinka.jpg", "gemini-gijinka.jpg", "moliply-architect.jpg"]:
            img = client.get(f"/static/characters/{fname}")
            assert img.status_code == 200, fname
            assert len(img.content) > 10_000

        # 2. Health, Metrics, and Public Pricing Directory
        assert client.get("/healthz").json()["ok"] is True
        assert "moliply_relay_channels_active" in client.get("/metrics").text
        pr = client.get("/v1/pricing").json()
        assert len(pr["models"]) >= 10
        assert any(m["avatar"].endswith("claude-gijinka.jpg") for m in pr["models"])

        # 3. Storefront Internal Bridge (moliply.shop -> moliply.com) mint + revoke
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
