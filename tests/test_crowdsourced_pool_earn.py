"""End-to-end tests for Crowdsourced Shared Account Pool & Provider Earnings (Codex Device Auth, Claude OAuth, Rest Windows, Payouts)."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from app.crypto import create_jwt, hash_password
from app.database import SessionLocal
from app.engine import account_pool, codex_device
from app.main import app
from app.models import RelayPoolAccount, RelayUser


def _admin_headers() -> dict[str, str]:
    tok, _ = create_jwt("test-admin", role="admin")
    return {"Authorization": f"Bearer {tok}"}


def _ensure_user_headers(email: str = "provider1@example.com") -> dict[str, str]:
    with SessionLocal() as db:
        u = db.query(RelayUser).filter(RelayUser.email == email).first()
        if u is None:
            db.add(RelayUser(email=email, password_hash=hash_password("TestPass123!")))
            db.commit()
    tok, _ = create_jwt(email, role="user")
    return {"Authorization": f"Bearer {tok}"}


def test_codex_device_auth_claude_oauth_and_dashboard():
    with TestClient(app) as client:
        u_hdrs = _ensure_user_headers("provider1@example.com")

        # 1. Mock OpenAI Codex Device Code Start & Poll Approval
        with patch.object(
            codex_device,
            "start_codex_device_auth",
            new=AsyncMock(return_value={
                "session_id": "sess-codex-1",
                "user_code": "MTIX-MR6JC",
                "verification_url": "https://auth.openai.com/codex/device",
                "interval": 5,
                "expires_in": 900,
            }),
        ):
            r_st = client.post("/api/v1/provider/codex/device/start", headers=u_hdrs, json={})
            assert r_st.status_code == 200, r_st.text
            assert r_st.json()["user_code"] == "MTIX-MR6JC"

        with patch.object(
            codex_device,
            "poll_codex_device_auth",
            new=AsyncMock(return_value={
                "status": "approved",
                "access_token": "eyJ-codex-access",
                "refresh_token": "rt-codex-refresh",
                "expires_in": 3600,
                "account_email": "carl@example.com",
                "plan_tier": "Plus",
                "proxy_id": None,
                "token_url": codex_device.CODEX_OAUTH_TOKEN_URL,
            }),
        ):
            r_pl = client.post("/api/v1/provider/codex/device/poll", headers=u_hdrs, json={"session_id": "sess-codex-1"})
            assert r_pl.status_code == 200, r_pl.text
            assert r_pl.json()["status"] == "approved"
            codex_acct_id = r_pl.json()["account_id"]

        # 2. Claude PKCE OAuth Start & Complete
        r_cst = client.post("/api/v1/provider/claude/oauth/start", headers=u_hdrs, json={})
        assert r_cst.status_code == 200, r_cst.text
        c_sid = r_cst.json()["session_id"]
        assert "claude.ai/oauth/authorize" in r_cst.json()["authorize_url"]

        with patch.object(
            codex_device,
            "complete_claude_oauth_pkce",
            new=AsyncMock(return_value={
                "access_token": "sk-ant-oat01-mock",
                "refresh_token": "sk-ant-ort01-mock",
                "expires_in": 3600,
                "account_email": "claude-pro@example.com",
                "plan_tier": "Pro",
                "proxy_id": None,
                "token_url": codex_device.CLAUDE_TOKEN_URL,
            }),
        ):
            r_cc = client.post(
                "/api/v1/provider/claude/oauth/complete",
                headers=u_hdrs,
                json={"session_id": c_sid, "code": "abc123#xyz789"},
            )
            assert r_cc.status_code == 200, r_cc.text
            assert r_cc.json()["plan_tier"] == "Pro"

        # 3. Public Shared Pool Dashboard & standalone /provider seller portal + regions API
        r_page = client.get("/provider")
        assert r_page.status_code == 200 and "MOLIPLY Provider" in r_page.text
        r_reg = client.get("/api/v1/provider/regions")
        assert r_reg.status_code == 200 and "regions" in r_reg.json()
        r_dash = client.get("/api/v1/pool/dashboard")
        assert r_dash.status_code == 200
        dash = r_dash.json()
        assert dash["total_accounts"] >= 2
        assert dash["providers"]["claude"]["total"] >= 1
        assert dash["providers"]["codex"]["total"] >= 1

        # 4. Daily rest window check works cleanly (including wrap-around midnight)
        with SessionLocal() as db:
            acct = db.get(RelayPoolAccount, codex_acct_id)
            acct.rest_start_hour_utc = 22
            acct.rest_duration_hours = 4
            assert account_pool.is_account_resting(acct, datetime(2026, 12, 6, 23, 0)) is True
            assert account_pool.is_account_resting(acct, datetime(2026, 12, 7, 1, 0)) is True
            assert account_pool.is_account_resting(acct, datetime(2026, 12, 7, 3, 0)) is False


def test_provider_earnings_split_credit_transfer_and_admin_withdraw():
    with TestClient(app) as client:
        email = "earner@example.com"
        u_hdrs = _ensure_user_headers(email)
        a_hdrs = _admin_headers()

        # Mint a user API key so instant credit transfer has a target key
        r_key = client.post(
            "/api/v1/admin/relay/keys",
            headers=a_hdrs,
            json={"label": "earner-key", "owner_email": email, "credit_limit_usd": 5.0, "delivery_mode": "new_key"},
        )
        assert r_key.status_code == 201

        # Import 1 codex token directly under earner@example.com
        r_imp = client.post(
            "/api/v1/provider/accounts/import",
            headers=u_hdrs,
            json={"provider_type": "codex", "lines": ["my-plus|sk-codex-test"], "exchange_refresh_token": False},
        )
        assert r_imp.status_code == 200 and r_imp.json()["added"] == 1

        # Simulate $10.00 retail revenue -> 70% ($7.00) credited to provider
        with SessionLocal() as db:
            acct = db.query(RelayPoolAccount).filter(RelayPoolAccount.owner_email == email).first()
            share = account_pool.settle_provider_earning(
                db, acct.id, request_id="req-earn-1", model="gpt-4o", retail_usd=Decimal("10.00"),
            )
            assert share == Decimal("7.000000")

        ov = client.get("/api/v1/provider/overview", headers=u_hdrs).json()
        assert ov["earnings"]["total_usd"] == 7.0
        assert ov["earnings"]["available_usd"] == 7.0

        # 1. Instant credit transfer ($2.00) -> immediately PAID, available drops to $5.00
        r_tr = client.post("/api/v1/provider/payouts/transfer-credit", headers=u_hdrs, json={"amount_usd": 2.0})
        assert r_tr.status_code == 200, r_tr.text

        # 2. Submit external withdrawal ($3.00) -> PENDING, available drops to $2.00
        r_wd = client.post(
            "/api/v1/provider/payouts/withdraw",
            headers=u_hdrs,
            json={"amount_usd": 3.0, "wallet_address": "2HVvSolanaWalletExample123", "network": "Solana-USDC"},
        )
        assert r_wd.status_code == 200, r_wd.text
        payout_id = r_wd.json()["payout_id"]

        ov2 = client.get("/api/v1/provider/overview", headers=u_hdrs).json()
        assert ov2["earnings"]["available_usd"] == 2.0

        # 3. Admin approves payout -> PAID
        r_ap = client.post(
            f"/api/v1/admin/relay/provider-payouts/{payout_id}/process",
            headers=a_hdrs,
            json={"status": "PAID", "admin_note": "tx:solana-ok"},
        )
        assert r_ap.status_code == 200 and r_ap.json()["status"] == "PAID"
