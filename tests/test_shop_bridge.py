"""Tests for moliply.shop <-> moliply.com Same-Email Key Top-Up & One-Click SSO Bridge."""

from __future__ import annotations

import os
from decimal import Decimal

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("RELAY_INTERNAL_SECRET", "test-bridge-secret-123")

from app.crypto import decode_jwt
from app.database import SessionLocal, init_db
from app.main import app
from app.models import RelayApiKey, RelayUser


@pytest.fixture()
def client():
    init_db()
    with TestClient(app) as c:
        yield c


def test_bridge_auto_topup_vs_new_key_and_sso(client: TestClient) -> None:
    from app.config import settings

    orig_secret = settings.relay_internal_secret
    settings.relay_internal_secret = "test-bridge-secret-123"
    headers = {"X-Relay-Internal-Secret": "test-bridge-secret-123"}
    email = "synergy-buyer@example.com"

    try:
        with SessionLocal() as db:
            db.query(RelayApiKey).filter(RelayApiKey.owner_email == email).delete()
            db.query(RelayUser).filter(RelayUser.email == email).delete()
            db.commit()

        # 1. First purchase with auto_topup mints a brand-new primary key
        r1 = client.post(
            "/internal/keys/mint",
            headers=headers,
            json={
                "credit_limit_usd": 10.0,
                "label": "Order 1",
                "owner_email": email,
                "order_no": "MOL-TEST-001",
                "delivery_mode": "auto_topup",
            },
        )
        assert r1.status_code == 201, r1.text
        d1 = r1.json()
        assert d1["topped_up_existing"] is False
        assert d1["plaintext_key"].startswith("sk-moliply-")
        assert "DELIVERY_MODE=NEW_KEY" in d1["delivery_text"]
        first_key_id = d1["key_id"]
        first_prefix = d1["key_prefix"]

        # 2. Second purchase with auto_topup tops up the SAME key (+20 USD -> 30 USD)
        r2 = client.post(
            "/internal/keys/mint",
            headers=headers,
            json={
                "credit_limit_usd": 20.0,
                "label": "Order 2",
                "owner_email": email,
                "order_no": "MOL-TEST-002",
                "delivery_mode": "auto_topup",
            },
        )
        assert r2.status_code == 201, r2.text
        d2 = r2.json()
        assert d2["topped_up_existing"] is True
        assert d2["key_id"] == first_key_id
        assert d2["key_prefix"] == first_prefix
        assert d2["plaintext_key"] == ""
        assert d2["remaining_usd"] == pytest.approx(30.0)
        assert "DELIVERY_MODE=AUTO_TOPUP" in d2["delivery_text"]

        # 3. Third purchase with explicit new_key mints an independent second key
        r3 = client.post(
            "/internal/keys/mint",
            headers=headers,
            json={
                "credit_limit_usd": 5.0,
                "label": "Order 3 Subproject",
                "owner_email": email,
                "order_no": "MOL-TEST-003",
                "delivery_mode": "new_key",
            },
        )
        assert r3.status_code == 201, r3.text
        d3 = r3.json()
        assert d3["topped_up_existing"] is False
        assert d3["key_id"] != first_key_id
        assert d3["plaintext_key"].startswith("sk-moliply-")

        # 4. Query keys by email via internal bridge
        r_list = client.get("/internal/keys/by-email", params={"email": email}, headers=headers)
        assert r_list.status_code == 200
        keys = r_list.json()["keys"]
        assert len(keys) == 2
        totals = sorted(k["credit_limit_usd"] for k in keys)
        assert totals == [5.0, 30.0]

        # 5. Mint one-click SSO ticket into /workspace
        r_sso = client.post(
            "/internal/sso/mint-ticket",
            headers=headers,
            json={"email": email, "next_path": "/workspace"},
        )
        assert r_sso.status_code == 200, r_sso.text
        sso = r_sso.json()
        assert "#oauth_token=" in sso["url"]
        claims = decode_jwt(sso["token"])
        assert claims is not None
        assert claims["sub"] == email
        assert claims["role"] == "user"

        # 6. Mint admin SSO ticket and verify standalone /admin console + /logs API
        r_adm_sso = client.post("/internal/sso/mint-admin-ticket", headers=headers)
        assert r_adm_sso.status_code == 200
        adm_sso = r_adm_sso.json()
        assert "/admin#admin_token=" in adm_sso["url"]
        adm_claims = decode_jwt(adm_sso["token"])
        assert adm_claims is not None and adm_claims["role"] == "admin"

        r_adm_html = client.get("/admin")
        assert r_adm_html.status_code == 200
        assert "AI 网关独占控制面" in r_adm_html.text

        r_logs = client.get("/api/v1/admin/relay/logs", headers={"Authorization": f"Bearer {adm_sso['token']}"})
        assert r_logs.status_code == 200
        assert "logs" in r_logs.json()
    finally:
        settings.relay_internal_secret = orig_secret
