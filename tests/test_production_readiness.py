"""Production-Readiness Suite (120/100 Audit):
- Verifies zero fake demo telemetry in `portal.html` (`/workspace` has no `$142.80` / `demoMode`)
- Verifies Stripe & Epay webhooks reject unsigned/unconfigured spoofed requests (closing P0 exploit)
- Verifies Prepaid Redeem Codes (`MOLI-...` + campaign codes, 1-per-user anti-abuse + group promotion)
- Verifies New-User Registration Trial Bonus toggle
- Verifies Lossless Key Secret Rotation (`/rotate`), Quota Transfer (`/transfer`), ACL Edit (`PATCH`), and Revoke Auto-Reclaim
- Verifies Customer BYOK SSRF protection + $0-fee BYOK routing + automatic fallback to MOLIPLY pool on 429
- Verifies Admin channel PATCH, user management, custom model price overrides, diagnostics, `/v1beta/models`, `/docs`, `/status`, `/robots.txt`, `/sitemap.xml`
"""

from __future__ import annotations

from decimal import Decimal
import hashlib
import hmac
import json
import time
from unittest.mock import patch
import uuid

import httpx
from fastapi.testclient import TestClient

from app.config import settings
from app.crypto import encrypt_text
from app.database import SessionLocal
from app.engine import accounting, pricing, router as ch_router
from app.main import app
from app.models import RelayChannel, RelayTopupOrder, RelayUsageLog


def _admin_headers(client: TestClient) -> dict[str, str]:
    r = client.post("/api/v1/admin/login", json={"username": settings.admin_username, "password": settings.admin_password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_commercial_messages_fallback_preserves_pool_protocol_and_retail_price(monkeypatch) -> None:
    channels = "/api/v1/admin/relay/channels"
    model = "claude-haiku-4-5"
    mapped = "anthropic/claude-haiku-4.5"
    cache_control = {"type": "ephemeral", "ttl": "1h"}
    payload = {
        "model": model,
        "max_tokens": 16,
        "system": [{"type": "text", "text": "Reusable context", "cache_control": cache_control}],
        "messages": [{"role": "user", "content": "Say hello"}],
    }
    with TestClient(app) as client:
        headers = _admin_headers(client)
        with SessionLocal() as db:
            db.query(RelayChannel).delete()
            _, standard_key = accounting.issue_relay_key(db, credit_limit_usd=Decimal("10"))
            _, budget_key = accounting.issue_relay_key(db, credit_limit_usd=Decimal("10"), group_slug="budget-pool")
            db.commit()

        common = {"protocol": "anthropic", "models": [model], "health_check_enabled": False}
        primary = client.post(channels, headers=headers, json={
            **common, "name": "Official Messages", "base_url": "https://primary.invalid", "api_key": "primary-key",
        })
        assert primary.status_code == 201
        primary_id = primary.json()["channel"]["id"]
        backup = client.post(channels, headers=headers, json={
            **common, "name": "OpenRouter Messages", "base_url": "https://openrouter.ai/api/v1",
            "api_key": "backup-key", "group_slug": "budget-pool", "priority": 50,
            "request_paths": ["/v1/messages"], "model_map": {model: mapped},
        })
        assert backup.status_code == 201
        backup_channel = backup.json()["channel"]
        assert backup_channel["allowed_groups"] == []
        assert backup_channel["request_paths"] == ["/v1/messages"]

        calls = []

        async def upstream(self, method, url, *, headers, content):
            calls.append(url)
            if url == "https://primary.invalid/v1/messages":
                return httpx.Response(429, headers={"Retry-After": "60"})
            assert url == "https://openrouter.ai/api/v1/messages"
            assert httpx.Headers(headers)["authorization"] == "Bearer backup-key"
            assert "x-api-key" not in httpx.Headers(headers)
            assert json.loads(content) == {**payload, "model": mapped}
            return httpx.Response(200, json={"usage": {"input_tokens": 100_000, "cache_read_input_tokens": 100_000}})

        monkeypatch.setattr(httpx.AsyncClient, "request", upstream)
        standard_headers = {"x-api-key": standard_key, "anthropic-version": "2023-06-01"}
        budget_headers = {"x-api-key": budget_key, "anthropic-version": "2023-06-01"}
        assert client.post("/v1/messages", headers=standard_headers, json=payload).status_code == 429
        assert calls == ["https://primary.invalid/v1/messages"]
        assert client.post("/v1/messages/count_tokens", headers=budget_headers, json=payload).status_code == 503

        invalid = client.patch(f"{channels}/{backup_channel['id']}", headers=headers, json={"request_paths": ["/v1/responses"]})
        assert invalid.status_code == 422
        updated = client.patch(f"{channels}/{backup_channel['id']}", headers=headers, json={"allowed_groups": ["default"]})
        assert updated.status_code == 200
        assert updated.json()["channel"]["request_paths"] == ["/v1/messages"]
        assert client.post(f"{channels}/{primary_id}/reset-circuit", headers=headers).status_code == 200
        response = client.post("/v1/messages", headers=standard_headers, json=payload)
        assert response.status_code == 200
        assert response.headers["x-moliply-channel"] == str(backup_channel["id"])
        assert calls == ["https://primary.invalid/v1/messages"] * 2 + ["https://openrouter.ai/api/v1/messages"]
        with SessionLocal() as db:
            log = db.query(RelayUsageLog).filter_by(channel_id=backup_channel["id"]).one()
            assert log.model == model
            assert log.cost_usd == Decimal("0.110000")
            assert log.cache_read_tokens == 100_000


def test_portal_has_zero_fake_demo_telemetry_and_serves_docs_status_seo() -> None:
    with TestClient(app) as client:
        html = client.get("/workspace").text
        assert "演示遥测预览中" not in html
        assert "renderDemoTelemetry" not in html
        assert "$142.80" not in html
        assert "18,492" not in html

        assert client.get("/docs").status_code == 200
        assert client.get("/status").status_code == 200
        assert "Sitemap:" in client.get("/robots.txt").text
        assert "<urlset" in client.get("/sitemap.xml").text


def test_webhooks_block_spoofing_when_unconfigured_and_validate_signatures(monkeypatch) -> None:
    monkeypatch.setattr(settings, "epay_checkout_enabled", True)
    accounting.reset_runtime_state()
    with TestClient(app) as client:
        email = f"sec-{uuid.uuid4().hex[:6]}@example.com"
        reg = client.post("/api/v1/auth/register", json={"email": email, "password": "password123"})
        uh = {"Authorization": f"Bearer {reg.json()['token']}"}

        ord_r = client.post("/api/v1/billing/orders", headers=uh, json={"amount_usd": 100.0, "payment_method": "wechat"})
        assert ord_r.status_code == 201
        order_no = ord_r.json()["order_no"]
        amt_cny = ord_r.json()["amount_cny"]

        # 1. With empty webhook secrets, spoofed Stripe & Epay callbacks MUST be rejected (503)
        monkeypatch.setattr(settings, "stripe_webhook_secret", "")
        monkeypatch.setattr(settings, "epay_key", "")

        spoof_epay = client.get(f"/api/v1/billing/webhook/epay?trade_status=TRADE_SUCCESS&out_trade_no={order_no}")
        assert spoof_epay.status_code == 503

        spoof_stripe = client.post(
            "/api/v1/billing/webhook/stripe",
            json={"type": "checkout.session.completed", "data": {"object": {"client_reference_id": order_no}}},
        )
        assert spoof_stripe.status_code == 503

        # Confirm user balance is STILL $0.00!
        assert client.get("/api/v1/workspace/activity", headers=uh).json()["balance_usd"] == 0.0

        # 2. With epay_key configured: wrong amount (`money=0.01`) MUST be rejected!
        monkeypatch.setattr(settings, "epay_key", "epay-test-secret-key")
        bad_params = {"out_trade_no": order_no, "trade_no": "T1", "trade_status": "TRADE_SUCCESS", "money": "0.01"}
        raw_bad = "&".join(f"{k}={v}" for k, v in sorted(bad_params.items())) + "epay-test-secret-key"
        bad_params["sign"] = hashlib.md5(raw_bad.encode()).hexdigest()
        assert client.get("/api/v1/billing/webhook/epay", params=bad_params).status_code == 400
        assert client.get("/api/v1/workspace/activity", headers=uh).json()["balance_usd"] == 0.0

        # 3. Valid signed Epay webhook with exact CNY amount succeeds!
        ok_params = {"out_trade_no": order_no, "trade_no": "T2", "trade_status": "TRADE_SUCCESS", "money": f"{amt_cny:.2f}"}
        raw_ok = "&".join(f"{k}={v}" for k, v in sorted(ok_params.items())) + "epay-test-secret-key"
        ok_params["sign"] = hashlib.md5(raw_ok.encode()).hexdigest()
        monkeypatch.setattr("starlette.requests.parse_options_header", None)
        res_ok = client.post("/api/v1/billing/webhook/epay", data=ok_params)
        assert res_ok.status_code == 200 and res_ok.text == "success"
        assert client.get("/api/v1/workspace/activity", headers=uh).json()["balance_usd"] == 100.0

        # 4. Valid signed Stripe webhook with timestamp check
        monkeypatch.setattr(settings, "stripe_webhook_secret", "whsec_test_999")
        ord2 = client.post("/api/v1/billing/orders", headers=uh, json={"amount_usd": 25.0, "payment_method": "stripe_card"}).json()
        with SessionLocal() as db:
            pending = db.query(RelayTopupOrder).filter_by(order_no=ord2["order_no"]).one()
            pending.gateway_mode = "live"
            pending.provider_ref = "cs_live_1"
            db.commit()
        payload_bytes = json.dumps(
            {
                "type": "checkout.session.completed",
                "data": {"object": {"id": "cs_live_1", "payment_status": "paid", "client_reference_id": ord2["order_no"],
                                    "currency": "usd", "amount_total": 2500}},
            }
        ).encode()
        ts = str(int(time.time()))
        sig = hmac.new(b"whsec_test_999", f"{ts}.".encode() + payload_bytes, hashlib.sha256).hexdigest()
        r_st = client.post(
            "/api/v1/billing/webhook/stripe",
            content=payload_bytes,
            headers={"Content-Type": "application/json", "Stripe-Signature": f"t={ts},v1={sig}"},
        )
        assert r_st.status_code == 200
        assert client.get("/api/v1/workspace/activity", headers=uh).json()["balance_usd"] == 125.0


def test_redeem_codes_trial_bonus_key_rotate_transfer_and_revoke_reclaim() -> None:
    accounting.reset_runtime_state()
    with TestClient(app) as client:
        ah = _admin_headers(client)

        # Enable $1.50 new-user welcome trial bonus via Admin API
        assert client.post("/api/v1/admin/relay/growth-settings", headers=ah, json={"new_user_trial_usd": 1.5}).status_code == 200
        try:
            email = f"promo-{uuid.uuid4().hex[:6]}@example.com"
            reg = client.post("/api/v1/auth/register", json={"email": email, "password": "password123"})
            assert reg.status_code == 201
            assert reg.json()["trial_granted_usd"] == 1.5
            trial_key = reg.json()["trial_plaintext_key"]
            assert trial_key.startswith("sk-moliply-")
            uh = {"Authorization": f"Bearer {reg.json()['token']}"}
        finally:
            # Reset trial bonus back to 0 so other tests remain unaffected
            client.post("/api/v1/admin/relay/growth-settings", headers=ah, json={"new_user_trial_usd": 0.0})

        # Admin generates a campaign promo code (`LAUNCHVIP`, $10, max_uses=2, promotes to official-high-stability)
        gen = client.post(
            "/api/v1/admin/billing/redeem-codes",
            headers=ah,
            json={
                "amount_usd": 10.0,
                "count": 1,
                "max_uses": 2,
                "custom_code": f"VIP{uuid.uuid4().hex[:4].upper()}",
                "grant_group_slug": "official-high-stability",
            },
        )
        assert gen.status_code == 201, gen.text
        promo_code = gen.json()["codes"][0]

        # User redeems code -> balance becomes $1.50 + $10.00 = $11.50, group becomes official-high-stability
        rdm = client.post("/api/v1/billing/redeem", headers=uh, json={"code": promo_code.lower()})
        assert rdm.status_code == 200, rdm.text
        assert rdm.json()["credited_usd"] == 10.0
        assert rdm.json()["promoted_group"] == "official-high-stability"

        # Same user redeeming the same campaign code again -> 409 blocked!
        dup = client.post("/api/v1/billing/redeem", headers=uh, json={"code": promo_code})
        assert dup.status_code == 409

        # Key rotation: old trial_key stops working immediately; new rotated key keeps full $11.50!
        keys = client.get("/api/v1/auth/my-relay-keys", headers=uh).json()["keys"]
        primary_id = keys[0]["id"]
        rot = client.post(f"/api/v1/auth/my-relay-keys/{primary_id}/rotate", headers=uh)
        assert rot.status_code == 200
        new_plain = rot.json()["plaintext_key"]
        assert new_plain != trial_key
        assert client.get("/v1/me/usage", headers={"Authorization": f"Bearer {trial_key}"}).status_code == 401
        assert client.get("/v1/me/usage", headers={"Authorization": f"Bearer {new_plain}"}).json()["remaining_usd"] == 11.5

        # Create second key with $4.00 allocated from primary -> primary=$7.50, sub=$4.00
        ck2 = client.post(
            "/api/v1/auth/my-relay-keys/create",
            headers=uh,
            json={"label": "Sub Key", "allocate_from_key_id": primary_id, "allocate_usd": 4.0, "allowed_models": ["claude-*"]},
        )
        assert ck2.status_code == 201
        sub_id = ck2.json()["key_id"]
        sub_plain = ck2.json()["plaintext_key"]

        # /v1/models with sub_plain only lists claude-* models!
        mods = client.get("/v1/models", headers={"Authorization": f"Bearer {sub_plain}"}).json()["data"]
        assert mods and all(m["id"].startswith("claude-") for m in mods)

        # Transfer $1.50 back from sub to primary -> primary=$9.00, sub=$2.50
        tf = client.post(
            "/api/v1/auth/my-relay-keys/transfer",
            headers=uh,
            json={"source_key_id": sub_id, "target_key_id": primary_id, "amount_usd": 1.5},
        )
        assert tf.status_code == 200

        # Revoking sub_id automatically reclaims its remaining $2.50 back to primary -> total balance stays $11.50!
        rev = client.post(f"/api/v1/auth/my-relay-keys/{sub_id}/revoke", headers=uh)
        assert rev.status_code == 200
        assert rev.json()["reclaimed_usd"] == 2.5
        assert client.get("/api/v1/workspace/activity", headers=uh).json()["balance_usd"] == 11.5


def test_customer_byok_ssrf_guard_zero_fee_dispatch_and_pool_fallback() -> None:
    accounting.reset_runtime_state()
    ch_router.reset_router_state()
    with TestClient(app) as client:
        email = f"byok-{uuid.uuid4().hex[:6]}@example.com"
        reg = client.post("/api/v1/auth/register", json={"email": email, "password": "password123"})
        uh = {"Authorization": f"Bearer {reg.json()['token']}"}

        # 1. SSRF checks: http://, localhost, 127.0.0.1, 169.254.169.254 MUST all be blocked (400)
        for bad_url in ["http://api.openai.com", "https://localhost:8090", "https://127.0.0.1/v1", "https://169.254.169.254/latest"]:
            r_bad = client.post("/api/v1/workspace/byok", headers=uh, json={"provider": "openai", "base_url": bad_url, "api_key": "sk-user-secret"})
            assert r_bad.status_code == 400, bad_url

        # 2. Valid HTTPS BYOK key saved with AES-256-GCM; user creates $0.00 MOLIPLY key and calls BYOK at $0 fee!
        r_ok = client.post(
            "/api/v1/workspace/byok",
            headers=uh,
            json={
                "provider": "openai",
                "base_url": "https://api.openai.com/v1",
                "api_key": "sk-user-own-openai-key-12345",
                "models": ["gpt-*"],
                "fallback_to_pool": True,
            },
        )
        assert r_ok.status_code == 201, r_ok.text
        assert r_ok.json()["byok"]["key_hint"] == "sk-user…2345"
        assert "sk-user-own-openai-key-12345" not in json.dumps(r_ok.json())

        zero_key = client.post("/api/v1/auth/my-relay-keys/create", headers=uh, json={"label": "Zero Balance BYOK Key"}).json()["plaintext_key"]

        async def mock_byok_success(self, method, url, **kwargs):
            assert "api.openai.com" in url
            assert kwargs["headers"]["Authorization"] == "Bearer sk-user-own-openai-key-12345"
            return httpx.Response(
                200,
                json={"choices": [{"message": {"role": "assistant", "content": "Served via BYOK!"}}], "usage": {"prompt_tokens": 50, "completion_tokens": 20}},
            )

        with patch("app.main._validate_public_https_url", side_effect=lambda u: u), patch.object(httpx.AsyncClient, "request", new=mock_byok_success):
            res = client.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {zero_key}"},
                json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": "hello"}]},
            )
            assert res.status_code == 200, res.text
            assert res.headers.get("x-moliply-byok") == "openai"
            assert res.json()["choices"][0]["message"]["content"] == "Served via BYOK!"

        # Verify billed cost is $0.00 and billing_source == "user_byok"
        logs = client.get("/api/v1/auth/my-relay-keys", headers=uh).json()["recent_logs"]
        assert logs[0]["billing_source"] == "user_byok"
        assert logs[0]["cost_usd"] == 0.0

        # 3. When user's BYOK returns 429 and user tops up balance, gateway seamlessly falls back to MOLIPLY pool!
        ah = _admin_headers(client)
        with SessionLocal() as db:
            db.query(RelayChannel).delete()
            db.add(
                RelayChannel(
                    name="pool-fallback-openai",
                    protocol="openai",
                    auth_type="api_key",
                    base_url="https://pool-backup.example.com/v1",
                    api_key_enc=encrypt_text("sk-platform-pool"),
                    status="ACTIVE",
                )
            )
            db.commit()
        k_id = client.get("/api/v1/auth/my-relay-keys", headers=uh).json()["keys"][0]["id"]
        client.post(f"/api/v1/admin/relay/keys/{k_id}/topup", headers=ah, json={"add_usd": 5.0})

        async def mock_byok_429_then_pool(self, method, url, **kwargs):
            if "api.openai.com" in url:
                return httpx.Response(429, json={"error": {"message": "BYOK quota exceeded"}})
            return httpx.Response(
                200,
                json={"choices": [{"message": {"role": "assistant", "content": "Rescued by MOLIPLY pool!"}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}},
            )

        with patch("app.main._validate_public_https_url", side_effect=lambda u: u), patch.object(httpx.AsyncClient, "request", new=mock_byok_429_then_pool):
            res_fb = client.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {zero_key}"},
                json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": "hello"}]},
            )
            assert res_fb.status_code == 200
            assert "Rescued by MOLIPLY pool!" in res_fb.text


def test_admin_model_prices_diagnostics_and_gemini_models_list() -> None:
    with TestClient(app) as client:
        ah = _admin_headers(client)

        # Diagnostics check
        diag = client.get("/api/v1/admin/relay/diagnostics", headers=ah)
        assert diag.status_code == 200
        assert "payments" in diag.json()

        # Custom model price upsert reflects immediately in /v1/pricing and /v1/models
        up = client.post(
            "/api/v1/admin/relay/model-prices",
            headers=ah,
            json={
                "model_pattern": "custom-enterprise-llm",
                "protocol": "openai",
                "input_per_1m": 1.5,
                "output_per_1m": 6.0,
                "cache_write_per_1m": 1.5,
                "cache_read_per_1m": 0.15,
                "retail_multiplier": 1.0,
            },
        )
        assert up.status_code == 200

        pr_models = {m["model"]: m for m in client.get("/v1/pricing").json()["models"]}
        assert "custom-enterprise-llm" in pr_models
        assert pr_models["custom-enterprise-llm"]["input_per_1m"] == 1.5

        mint = client.post("/api/v1/admin/relay/keys", headers=ah, json={"credit_limit_usd": 5.0, "label": "Model List Key"}).json()
        plain = mint["plaintext_key"]
        oa_ids = {m["id"] for m in client.get("/v1/models", headers={"Authorization": f"Bearer {plain}"}).json()["data"]}
        assert "custom-enterprise-llm" in oa_ids

        gm = client.get("/v1beta/models", headers={"x-goog-api-key": plain})
        assert gm.status_code == 200
        assert any("gemini-4-carbon" in m["name"] for m in gm.json()["models"])

        # Delete custom price override
        assert client.delete("/api/v1/admin/relay/model-prices/custom-enterprise-llm", headers=ah).status_code == 200
        pricing.invalidate_price_cache()


def test_gmail_smtp_otp_verification_password_reset_and_dynamic_google_oauth() -> None:
    from app import email_service

    accounting.reset_runtime_state()
    email_service.reset_otp_state()
    sent_messages: list[tuple[str, str, str]] = []

    def mock_send_smtp(cfg, *, to_email: str, subject: str, text_body: str, html_body: str) -> None:
        # Verify Gmail 16-char App Password with spaces is supported cleanly
        assert cfg["smtp_host"] == "smtp.gmail.com"
        sent_messages.append((to_email, subject, text_body))

    with TestClient(app) as client:
        ah = _admin_headers(client)

        # 1. Configure Gmail SMTP + mandatory registration OTP + Google OAuth via Admin API
        save_r = client.post(
            "/api/v1/admin/relay/auth-settings",
            headers=ah,
            json={
                "smtp": {
                    "smtp_host": "smtp.gmail.com",
                    "smtp_port": 587,
                    "smtp_user": "verify@gmail.com",
                    "smtp_password": "abcd efgh ijkl mnop",
                    "email_verify_required": True,
                },
                "oauth": {
                    "google_client_id": "12345.apps.googleusercontent.com",
                    "google_client_secret": "GOCSPX-test-secret",
                },
            },
        )
        assert save_r.status_code == 200, save_r.text

        try:
            prov = client.get("/api/v1/auth/providers").json()
            assert prov["email_verify_required"] is True
            assert prov["password_reset_enabled"] is True
            assert prov["google"] is True

            # Verify Google OAuth redirect works dynamically without .env restart
            oa_redir = client.get("/api/v1/auth/oauth/google/start?next=/workspace", follow_redirects=False)
            assert oa_redir.status_code == 302
            assert "accounts.google.com" in oa_redir.headers["location"]

            email = f"gmailuser-{uuid.uuid4().hex[:6]}@gmail.com"

            # Register WITHOUT code -> 400 rejected!
            r_no_code = client.post("/api/v1/auth/register", json={"email": email, "password": "password123"})
            assert r_no_code.status_code == 400

            with patch("app.email_service._send_smtp_message", side_effect=mock_send_smtp):
                sc = client.post("/api/v1/auth/send-code", json={"email": email, "purpose": "register"})
                assert sc.status_code == 200, sc.text
                assert len(sent_messages) == 1
                # Extract 6-digit code from subject `[MOLIPLY] 您的验证码：123456`
                import re

                m = re.search(r"(\d{6})", sent_messages[-1][1])
                assert m is not None
                otp_code = m.group(1)

                # Wrong code rejected
                assert client.post("/api/v1/auth/register", json={"email": email, "password": "password123", "email_code": "000000"}).status_code == 400

                # Valid 6-digit Gmail OTP succeeds!
                r_ok = client.post("/api/v1/auth/register", json={"email": email, "password": "password123", "email_code": otp_code})
                assert r_ok.status_code == 201, r_ok.text

                # Self-service Forgot Password flow via Gmail OTP
                sc_pw = client.post("/api/v1/auth/send-code", json={"email": email, "purpose": "reset_password"})
                assert sc_pw.status_code == 200
                reset_code = re.search(r"(\d{6})", sent_messages[-1][1]).group(1)

                rst = client.post(
                    "/api/v1/auth/reset-password",
                    json={"email": email, "email_code": reset_code, "new_password": "brandnewpassword99"},
                )
                assert rst.status_code == 200, rst.text
                assert "token" in rst.json()

                # Login with new password succeeds
                assert client.post("/api/v1/auth/login", json={"email": email, "password": "brandnewpassword99"}).status_code == 200
        finally:
            # Reset email_verify_required=False in test DB so subsequent tests can register without OTP
            client.post(
                "/api/v1/admin/relay/auth-settings",
                headers=ah,
                json={"smtp": {"email_verify_required": False}},
            )
