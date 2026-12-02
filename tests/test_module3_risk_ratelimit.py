"""Module 3 Unit & Integration Tests:
- 3-tier RPM & TPM rate limiting (`key` / `user` / `group`) with standard 429 headers
- Key `allowed_protocols` & `allowed_models` ACL enforcement
- Spend velocity anomaly detection with multi-IM webhooks (Feishu/WeCom/Slack) & optional `auto_freeze_enabled`
- Registration anti-abuse: disposable email + subdomain block, IP rate limit, and Turnstile hook
"""

from __future__ import annotations

from decimal import Decimal
import uuid
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from app.alerts import reset_alert_dedup
from app.config import settings
from app.crypto import encrypt_text, hash_password
from app.database import SessionLocal
from app.engine import accounting, risk, router as ch_router
from app.main import app
from app.models import RelayApiKey, RelayChannel, RelayUser


def test_three_tier_rpm_tpm_and_key_acls() -> None:
    with TestClient(app) as client:
        accounting.reset_runtime_state()
        ch_router.reset_router_state()
        email = f"rl-{uuid.uuid4().hex[:6]}@example.com"

        with SessionLocal() as db:
            db.query(RelayChannel).delete()
            db.add(
                RelayChannel(
                    name="m3-ch",
                    protocol="openai",
                    auth_type="api_key",
                    base_url="https://rl.example.com/v1",
                    api_key_enc=encrypt_text("sk-rl"),
                    status="ACTIVE",
                )
            )
            # Create user with tight user-level RPM=2 (burst=2) while individual sub-keys have RPM=100
            user = RelayUser(email=email, password_hash=hash_password("123456"), rpm_limit=2, tpm_limit=500_000)
            db.add(user)
            _, k1 = accounting.issue_relay_key(db, credit_limit_usd=Decimal("10.0"), owner_email=email, rpm_limit=100, tpm_limit=500_000)
            _, k2 = accounting.issue_relay_key(
                db,
                credit_limit_usd=Decimal("10.0"),
                owner_email=email,
                rpm_limit=100,
                tpm_limit=1000,
                allowed_protocols=["openai"],
                allowed_models=["gpt-6*"],
            )
            db.commit()

        async def mock_req(self, method, url, **kwargs):
            return httpx.Response(
                200,
                json={"choices": [{"message": {"role": "assistant", "content": "ok"}}], "usage": {"prompt_tokens": 900, "completion_tokens": 50}},
            )

        with patch.object(httpx.AsyncClient, "request", new=mock_req):
            # 1. Model ACL check: k2 only allows gpt-6*, calling deepseek-r1 -> 403
            r_acl = client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {k2}"}, json={"model": "deepseek-r1", "messages": [{"role": "user", "content": "hi"}]})
            assert r_acl.status_code == 403

            # 2. User-level RPM enforcement across split keys k1 + k2 (rpm_limit=2 -> 3rd call hits user 429!)
            assert client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {k1}"}, json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": "1"}]}).status_code == 200
            assert client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {k2}"}, json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": "2"}]}).status_code == 200
            r_429 = client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {k1}"}, json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": "3"}]})
            assert r_429.status_code == 429
            assert r_429.headers["X-RateLimit-Scope"] == "user"
            assert r_429.headers["X-RateLimit-Metric"] == "rpm"
            assert int(r_429.headers["Retry-After"]) >= 1

            # 3. Key-level TPM enforcement (tpm_limit=1000 -> after 950 actual tokens, a ~300-token prompt exceeds 1000 TPM!)
            accounting.reset_runtime_state()
            assert client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {k2}"}, json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": "first"}]}).status_code == 200
            big_prompt = "token " * 350
            r_tpm = client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {k2}"}, json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": big_prompt}]})
            assert r_tpm.status_code == 429
            assert r_tpm.headers["X-RateLimit-Metric"] == "tpm"


def test_spend_velocity_multi_im_alerts_and_optional_auto_freeze(monkeypatch) -> None:
    accounting.reset_runtime_state()
    reset_alert_dedup()

    captured_webhooks: list[tuple[str, dict]] = []

    def mock_sync_post(self, url, **kwargs):
        captured_webhooks.append((url, kwargs.get("json") or {}))
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(settings, "alert_feishu_webhook_url", "https://open.feishu.cn/hook/test")
    monkeypatch.setattr(settings, "alert_wecom_webhook_url", "https://qyapi.weixin.qq.com/hook/test")
    monkeypatch.setattr(settings, "alert_slack_webhook_url", "https://hooks.slack.com/services/test")

    with SessionLocal() as db:
        k_row, plain_k = accounting.issue_relay_key(db, credit_limit_usd=Decimal("100.0"), owner_email="whale@example.com")
        db.commit()
        kid = k_row.id

        # Case A: auto_freeze_enabled = False (alert only, key stays ACTIVE)
        risk.save_risk_policy(db, spend_5m_usd=5.0, spend_1h_usd=20.0, auto_freeze_enabled=False)
        with patch.object(httpx.Client, "post", new=mock_sync_post):
            res_a = risk.evaluate_spend_anomaly(db, key_id=kid, user_email="whale@example.com", cost_usd=Decimal("6.50"), model="claude-opus-5-5", sync_alert=True)
        assert res_a["triggered"] is True
        assert res_a["frozen"] is False
        assert len(captured_webhooks) == 3  # Feishu + WeCom + Slack all received formatted payloads!
        assert any(p.get("msg_type") == "interactive" for _, p in captured_webhooks)
        assert any(p.get("msgtype") == "markdown" for _, p in captured_webhooks)
        assert accounting.authenticate_key(db, plain_k) is not None

        # Case B: Operator enables optional auto_freeze_enabled = True -> key immediately freezes as FROZEN_RISK!
        reset_alert_dedup()
        risk.save_risk_policy(db, spend_5m_usd=5.0, spend_1h_usd=20.0, auto_freeze_enabled=True)
        with patch.object(httpx.Client, "post", new=mock_sync_post):
            res_b = risk.evaluate_spend_anomaly(db, key_id=kid, user_email="whale@example.com", cost_usd=Decimal("1.00"), model="claude-opus-5-5", sync_alert=True)
        assert res_b["triggered"] is True
        assert res_b["frozen"] is True
        db.refresh(k_row)
        assert k_row.status == "FROZEN_RISK"
        assert accounting.authenticate_key(db, plain_k) is None

        # Unfreeze restores key cleanly
        assert accounting.unfreeze_key(db, kid) is True
        assert accounting.authenticate_key(db, plain_k) is not None
        # Reset policy back to non-freezing default for subsequent tests
        risk.save_risk_policy(db, spend_5m_usd=5.0, spend_1h_usd=20.0, auto_freeze_enabled=False)


def test_disposable_subdomain_block_turnstile_and_ip_rate_limit(monkeypatch) -> None:
    accounting.reset_runtime_state()
    with TestClient(app) as client:
        # 1. Disposable domain & subdomain blocked
        r_disp = client.post("/api/v1/auth/register", json={"email": "bot@sub.mailinator.com", "password": "password123"})
        assert r_disp.status_code == 400

        # 2. Turnstile verification hook when configured
        monkeypatch.setattr(settings, "turnstile_secret_key", "cf-secret-test")
        monkeypatch.setattr(settings, "turnstile_site_key", "cf-site-test")
        assert client.get("/api/v1/auth/providers").json()["turnstile_enabled"] is True

        r_missing_ts = client.post("/api/v1/auth/register", json={"email": "human@example.com", "password": "password123"})
        assert r_missing_ts.status_code == 400

        with patch("app.auth_routes._post_turnstile_siteverify", return_value={"success": True}):
            r_ok_ts = client.post(
                "/api/v1/auth/register",
                json={"email": f"human-{uuid.uuid4().hex[:6]}@example.com", "password": "password123", "turnstile_token": "tok-valid"},
            )
            assert r_ok_ts.status_code == 201

        # 3. IP rate limit on register
        monkeypatch.setattr(settings, "turnstile_secret_key", "")
        monkeypatch.setattr(settings, "auth_ip_rpm_limit", 2)
        accounting.reset_runtime_state()
        headers = {"X-Forwarded-For": "203.0.113.77"}
        client.post("/api/v1/auth/register", headers=headers, json={"email": f"u1-{uuid.uuid4().hex[:5]}@example.com", "password": "password123"})
        client.post("/api/v1/auth/register", headers=headers, json={"email": f"u2-{uuid.uuid4().hex[:5]}@example.com", "password": "password123"})
        r_ip_429 = client.post("/api/v1/auth/register", headers=headers, json={"email": f"u3-{uuid.uuid4().hex[:5]}@example.com", "password": "password123"})
        assert r_ip_429.status_code == 429
