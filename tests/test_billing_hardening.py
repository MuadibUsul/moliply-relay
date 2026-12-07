from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
import hashlib
import hmac
import json
from threading import Barrier
import time
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import Session

from app.billing_routes import _epay_sign
from app.config import settings
from app.crypto import create_jwt, decrypt_text
from app.database import Base, SessionLocal
from app.engine import accounting
from app.main import app
from app.migrations import downgrade, upgrade
from app.models import RelayApiKey, RelayRedeemCode, RelayTopupOrder, RelayUser


def _new_owner() -> tuple[str, dict[str, str]]:
    email = f"billing-{uuid4().hex}@example.com"
    with SessionLocal() as db:
        db.add(RelayUser(email=email, password_hash=""))
        db.commit()
    token, _ = create_jwt(email, role="user")
    return email, {"Authorization": f"Bearer {token}"}


def _admin_headers(client: TestClient) -> dict[str, str]:
    response = client.post(
        "/api/v1/admin/login",
        json={"username": settings.admin_username, "password": settings.admin_password},
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


def _order_path(client: TestClient, owner: dict[str, str], *, target_key_id: int | None = None) -> str:
    response = client.post(
        "/api/v1/billing/orders",
        headers=owner,
        json={"amount_usd": 10, "payment_method": "usdt", "target_key_id": target_key_id},
    )
    assert response.status_code == 201, response.text
    return f"/api/v1/billing/orders/{response.json()['order_no']}"


def _mark_paid_path(order_path: str) -> str:
    return f"{order_path.replace('/billing/', '/admin/billing/')}/mark-paid"


def test_wise_order_is_credited_only_after_verified_staff_confirmation(monkeypatch) -> None:
    link = "https://wise.com/pay/business/moliply-fixture"
    monkeypatch.setitem(settings.__dict__, "wise_payment_link", link)
    with TestClient(app) as client:
        email, owner = _new_owner()
        _, other = _new_owner()
        admin = _admin_headers(client)
        with SessionLocal() as db:
            key, _ = accounting.issue_relay_key(db, credit_limit_usd=5, owner_email=email)
            key_id = key.id
            db.commit()

        method = client.get("/api/v1/billing/methods").json()["methods"][0]
        assert method["id"] == "wise"
        assert "fixed_amount_usd" not in method
        post = {"amount_usd": 12.34, "payment_method": "wise", "target_key_id": key_id}
        order = client.post("/api/v1/billing/orders", headers=owner, json=post)
        assert order.status_code == 201, order.text
        details = order.json()
        assert (details["currency"], details["gateway_mode"]) == ("USD", "manual")
        checkout = urlsplit(details["checkout_url"])
        assert checkout._replace(query="").geturl() == link
        assert parse_qs(checkout.query) == {
            "amount": ["12.34"], "currency": ["USD"], "description": [f"Moliply order {details['order_no']}"],
        }
        path = f"/api/v1/billing/orders/{details['order_no']}"
        assert client.get(path, headers=owner).json()["checkout_url"] == details["checkout_url"]
        ref_path = f"{path}/wise-reference"
        assert client.post(ref_path, headers=other, json={"reference": "Wise-Claim-735"}).status_code == 404
        filed = client.post(ref_path, headers=owner, json={"reference": "Wise-Claim-735"})
        assert filed.status_code == 200, filed.text
        assert (filed.json()["payment_reference"], filed.json()["status"]) == ("Wise-Claim-735", "PENDING")
        assert client.post(f"{path}/cancel", headers=owner).status_code == 409
        assert client.post(_mark_paid_path(path), headers=admin).status_code == 422
        assert client.post(_mark_paid_path(path), headers=admin, json={"received_amount_usd": "12.33", "provider_ref": "wise-confirm-735"}).status_code == 422
        with SessionLocal() as db:
            assert db.get(RelayApiKey, key_id).credit_limit_usd == Decimal("5")

        proof = {"received_amount_usd": "12.34", "provider_ref": f"wise-{uuid4().hex}"}
        assert client.post(_mark_paid_path(path), headers=owner, json=proof).status_code == 401
        paid = client.post(_mark_paid_path(path), headers=admin, json=proof)
        assert paid.status_code == 200, paid.text
        assert paid.json()["provider_ref"] == proof["provider_ref"].upper()
        assert client.post(_mark_paid_path(path), headers=admin, json={**proof, "provider_ref": " " + proof["provider_ref"].upper()}).status_code == 200
        assert client.post(_mark_paid_path(path), headers=admin, json={**proof, "provider_ref": "unrelated-ref"}).status_code == 409
        assert client.post(ref_path, headers=owner, json={"reference": "change-after-paid"}).status_code == 409
        with SessionLocal() as db:
            assert db.get(RelayApiKey, key_id).credit_limit_usd == Decimal("17.34")


def test_reusable_fixed_wise_checkout_requires_the_link_amount(monkeypatch) -> None:
    link = "https://wise.com/pay/r/FixtureReusable10"
    monkeypatch.setitem(settings.__dict__, "wise_payment_link", link)
    monkeypatch.setitem(settings.__dict__, "wise_fixed_amount_usd", "10.00")

    with TestClient(app) as client:
        email, owner = _new_owner()
        method = client.get("/api/v1/billing/methods").json()["methods"][0]
        assert method["id"] == "wise"
        assert method["fixed_amount_usd"] == 10
        for amount in (9.99, 9.999, 10.01, 20):
            rejected = client.post("/api/v1/billing/orders", headers=owner, json={"amount_usd": amount, "payment_method": "wise"})
            assert rejected.status_code == 400
        with SessionLocal() as db:
            assert db.query(RelayTopupOrder).filter_by(user_email=email).count() == 0

        accepted = client.post("/api/v1/billing/orders", headers=owner, json={"amount_usd": 10, "payment_method": "wise"})
        assert accepted.status_code == 201, accepted.text
        order = accepted.json()
        assert (order["amount_usd"], order["currency"], order["gateway_mode"], order["status"]) == (10, "USD", "manual", "PENDING")
        assert order["checkout_url"] == link
        assert client.get(f"/api/v1/billing/orders/{order['order_no']}", headers=owner).json()["checkout_url"] == link


def test_admin_can_find_close_and_reconcile_wise_orders(monkeypatch) -> None:
    monkeypatch.setitem(settings.__dict__, "wise_payment_link", "https://wise.com/pay/business/moliply-fixture")
    with TestClient(app) as client:
        email, owner = _new_owner()
        admin = _admin_headers(client)
        orders_path = "/api/v1/billing/orders"
        admin_orders_path = "/api/v1/admin/billing/orders"
        payload = {"amount_usd": 10, "payment_method": "wise"}
        created = client.post(orders_path, headers=owner, json=payload)
        assert created.status_code == 201, created.text
        number = created.json()["order_no"]
        path = f"{orders_path}/{number}"
        cancel_path = f"{admin_orders_path}/{number}/wise-cancel"
        lookup = {"order_no": number, "limit": 1}
        queue = {"wise_review": True, "limit": 1}
        assert not client.get(admin_orders_path, headers=admin, params={**lookup, **queue}).json()["orders"]

        assert client.post(f"{path}/wise-reference", headers=owner, json={"reference": "submitted-123"}).status_code == 200
        newer = client.post(orders_path, headers=owner, json=payload)
        assert newer.status_code == 201, newer.text
        newer_path = f"{orders_path}/{newer.json()['order_no']}"
        assert client.get(admin_orders_path, headers=admin, params={"limit": 1}).json()["orders"][0]["order_no"] != number
        assert client.get(admin_orders_path, headers=admin, params=queue).json()["orders"][0]["order_no"] == number

        assert client.post(cancel_path, headers=owner).status_code == 401
        assert client.post(cancel_path, headers=admin).json()["status"] == "CANCELLED"
        assert client.post(cancel_path, headers=admin).status_code == 200
        assert not client.get(admin_orders_path, headers=admin, params={**lookup, **queue}).json()["orders"]
        found = client.get(admin_orders_path, headers=admin, params=lookup).json()["orders"]
        assert [(o["order_no"], o["status"], o["payment_reference"]) for o in found] == [(number, "CANCELLED", "submitted-123")]
        with SessionLocal() as db:
            assert db.query(RelayApiKey).filter_by(owner_email=email).count() == 0

        proof = {"provider_ref": f"wise-{uuid4().hex}", "received_amount_usd": "10.00"}
        assert client.post(_mark_paid_path(path), headers=admin).status_code == 422
        paid = client.post(_mark_paid_path(path), headers=admin, json=proof)
        assert paid.status_code == 200, paid.text
        assert paid.json()["status"] == "PAID"
        assert client.post(_mark_paid_path(path), headers=admin, json=proof).status_code == 200
        assert client.post(cancel_path, headers=admin).status_code == 409

        assert client.post(f"{newer_path}/cancel", headers=owner).status_code == 200
        assert client.post(_mark_paid_path(newer_path), headers=admin, json=proof).status_code == 409
        assert client.get(newer_path, headers=owner).json()["status"] == "CANCELLED"
        with SessionLocal() as db:
            assert db.query(RelayApiKey).filter_by(owner_email=email).one().credit_limit_usd == Decimal("10")


def test_invalid_fixed_wise_configuration_hides_checkout(monkeypatch) -> None:
    with TestClient(app) as client:
        email, owner = _new_owner()
        link = "https://wise.com/pay/r/FixtureReusable10"
        invalid = [(link, amount) for amount in ("", "0.99", "10.001", "5000.01", "NaN", "invalid")]
        invalid.extend((invalid_link, "10.00") for invalid_link in (
            link + "?amount=15", link + "#share", link.replace("wise.com", "wise.com.evil.invalid"),
        ))
        for candidate, amount in invalid:
            monkeypatch.setitem(settings.__dict__, "wise_payment_link", candidate)
            monkeypatch.setitem(settings.__dict__, "wise_fixed_amount_usd", amount)
            assert all(method["id"] != "wise" for method in client.get("/api/v1/billing/methods").json()["methods"])
            assert client.post("/api/v1/billing/orders", headers=owner, json={"amount_usd": 10, "payment_method": "wise"}).status_code == 400
        with SessionLocal() as db:
            assert db.query(RelayTopupOrder).filter_by(user_email=email).count() == 0


def test_wise_transfer_reference_cannot_fund_two_orders_concurrently(monkeypatch) -> None:
    monkeypatch.setitem(settings.__dict__, "wise_payment_link", "https://wise.com/pay/business/moliply-fixture")
    with TestClient(app) as client:
        email, owner = _new_owner()
        admin = _admin_headers(client)
        paths = []
        for _ in range(2):
            result = client.post("/api/v1/billing/orders", headers=owner, json={"amount_usd": 10, "payment_method": "wise"})
            assert result.status_code == 201, result.text
            paths.append(_mark_paid_path(f"/api/v1/billing/orders/{result.json()['order_no']}"))

        start = Barrier(2, timeout=5)
        ref = f"wise-{uuid4().hex}"

        def confirm(path: str) -> int:
            start.wait()
            return client.post(path, headers=admin, json={"provider_ref": ref, "received_amount_usd": 10}).status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sorted(pool.map(confirm, paths)) == [200, 409]

        with SessionLocal() as db:
            assert sorted(order.status for order in db.query(RelayTopupOrder).filter_by(user_email=email)) == ["PAID", "PENDING"]
            assert db.query(RelayApiKey).filter_by(owner_email=email).one().credit_limit_usd == Decimal("10")


def test_hidden_epay_methods_reject_new_orders_and_keep_signed_existing_payments(monkeypatch) -> None:
    monkeypatch.setitem(settings.__dict__, "epay_checkout_enabled", False)
    monkeypatch.setattr(settings, "epay_key", "fixture-epay-signing-key")
    monkeypatch.setattr(settings, "epay_pid", "fixture-epay-merchant")
    monkeypatch.setattr(settings, "epay_url", "https://merchant.example.com")
    with TestClient(app) as client:
        email, owner = _new_owner()
        methods = {method["id"] for method in client.get("/api/v1/billing/methods").json()["methods"]}
        assert {"stripe_card", "usdt"} <= methods
        for method in ("wechat", "alipay"):
            assert method not in methods
            assert client.post("/api/v1/billing/orders", headers=owner, json={"amount_usd": 10, "payment_method": method}).status_code == 400

        order_no = f"TOP-{uuid4().hex}"
        with SessionLocal() as db:
            db.add(RelayTopupOrder(order_no=order_no, user_email=email, amount_usd=Decimal("10"), amount_cny=Decimal("72.50"),
                                   currency="CNY", payment_method="wechat", gateway_mode="live"))
            db.commit()
        data = {"pid": settings.epay_pid, "type": "wxpay", "out_trade_no": order_no, "trade_status": "TRADE_SUCCESS",
                "trade_no": "fixture-epay-existing-paid", "money": "72.50"}
        data["sign"] = _epay_sign(data, settings.epay_key)
        response = client.post("/api/v1/billing/webhook/epay", data=data)
        assert response.status_code == 200 and response.text == "success"
        assert client.get(f"/api/v1/billing/orders/{order_no}", headers=owner).json()["status"] == "PAID"


def test_invalid_or_missing_wise_link_never_creates_order(monkeypatch) -> None:
    with TestClient(app) as client:
        email, owner = _new_owner()
        for link in ("", "http://wise.com/pay/business/moliply", "https://wise.com.evil.invalid/pay/business/moliply",
                     "https://wise.com/pay/business/moliply?return=https://outside.invalid", "https://wise.com/pay/r/one-off"):
            monkeypatch.setitem(settings.__dict__, "wise_payment_link", link)
            methods = {method["id"] for method in client.get("/api/v1/billing/methods").json()["methods"]}
            assert "wise" not in methods
            assert client.post("/api/v1/billing/orders", headers=owner, json={"amount_usd": 10, "payment_method": "wise"}).status_code == 400
        with SessionLocal() as db:
            assert db.query(RelayTopupOrder).filter_by(user_email=email).count() == 0


def test_wise_migration_backfills_existing_orders_and_installs_unique_index(tmp_path) -> None:
    engine = create_engine(f"sqlite:///{(tmp_path / 'wise-schema.sqlite3').as_posix()}")
    try:
        Base.metadata.create_all(engine)
        upgrade(engine)
        with Session(engine) as db:
            db.add(RelayTopupOrder(order_no="legacy-order", user_email="billing@example.invalid",
                                   amount_usd=Decimal("10"), payment_method="stripe_card"))
            db.commit()
        assert downgrade(engine, target="0009_operator_analytics") == ["0017_perf_indexes", "0016_model_fallback_and_audit", "0015_hardening_constraints", "0014_crowdsourced_pool_earn", "0013_subscription_pool", "0012_account_pool_channel", "0011_cache_savings_telemetry", "0010_wise_checkout"]
        assert "payment_reference" not in {column["name"] for column in inspect(engine).get_columns("relay_topup_orders")}
        assert upgrade(engine) == ["0010_wise_checkout", "0011_cache_savings_telemetry", "0012_account_pool_channel", "0013_subscription_pool", "0014_crowdsourced_pool_earn", "0015_hardening_constraints", "0016_model_fallback_and_audit", "0017_perf_indexes"]
        assert upgrade(engine) == []
        indexes = {index["name"]: index for index in inspect(engine).get_indexes("relay_topup_orders")}
        assert indexes["uq_relay_topup_orders_wise_provider_ref"]["unique"] == 1
        with engine.connect() as conn:
            assert conn.scalar(text("SELECT payment_reference FROM relay_topup_orders WHERE order_no = 'legacy-order'")) == ""
    finally:
        engine.dispose()


def test_new_topup_key_is_stored_encrypted_and_delivered_once_to_owner() -> None:
    with TestClient(app) as client:
        _, owner = _new_owner()
        _, other_owner = _new_owner()
        admin = _admin_headers(client)
        path = _order_path(client, owner)
        order_no = path.rsplit("/", 1)[1]
        marked = client.post(_mark_paid_path(path), headers=admin)
        assert marked.status_code == 200
        with SessionLocal() as db:
            stored = db.query(RelayTopupOrder).filter_by(order_no=order_no).one().issued_key_plaintext_once
            assert stored.startswith("enc:"), "Pending key delivery should be encrypted"
            expected_key = decrypt_text(stored.removeprefix("enc:"))

        assert marked.json()["plaintext_key"] == ""
        assert client.get(path, headers=other_owner).status_code == 404
        with ThreadPoolExecutor(max_workers=2) as pool:
            pending = [pool.submit(client.get, path, headers=owner) for _ in range(2)]
            delivered = [request.result() for request in pending]
        assert all(response.headers["cache-control"] == "no-store" for response in delivered)
        assert sorted(response.json()["plaintext_key"] for response in delivered) == ["", expected_key]
        assert client.get(path, headers=owner).json()["plaintext_key"] == ""
        with SessionLocal() as db:
            order = db.query(RelayTopupOrder).filter_by(order_no=order_no).one()
            assert not order.issued_key_plaintext_once


def test_concurrent_topups_and_payment_retry_credit_each_order_once() -> None:
    with TestClient(app) as client:
        email, owner = _new_owner()
        admin = _admin_headers(client)
        with SessionLocal() as db:
            key, _ = accounting.issue_relay_key(db, credit_limit_usd=3, owner_email=email)
            key.used_usd = Decimal("3")
            key.status = "EXHAUSTED"
            key_id = key.id
            db.commit()

        orders = [_order_path(client, owner, target_key_id=key_id) for _ in range(2)]
        start = Barrier(3, timeout=5)

        def pay(path: str) -> int:
            start.wait()
            return client.post(_mark_paid_path(path), headers=admin).status_code

        with ThreadPoolExecutor(max_workers=3) as pool:
            assert list(pool.map(pay, (*orders, orders[0]))) == [200, 200, 200]

        with SessionLocal() as db:
            key = db.get(RelayApiKey, key_id)
            assert key.credit_limit_usd == Decimal("23")
            assert key.used_usd == Decimal("3")
            assert key.status == "ACTIVE"


def test_cancellation_and_fulfillment_are_mutually_exclusive() -> None:
    with TestClient(app) as client:
        email, owner = _new_owner()
        admin = _admin_headers(client)
        path = _order_path(client, owner)
        start = Barrier(2, timeout=5)

        def post(path: str, headers: dict[str, str]) -> int:
            start.wait()
            return client.post(path, headers=headers).status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            cancel = pool.submit(post, f"{path}/cancel", owner)
            pay = pool.submit(post, _mark_paid_path(path), admin)
            outcomes = (cancel.result(), pay.result())
        assert outcomes in {(200, 400), (400, 200)}

        cancelled = outcomes[0] == 200
        assert client.get(path, headers=owner).json()["status"] == ("CANCELLED" if cancelled else "PAID")
        with SessionLocal() as db:
            keys = db.query(RelayApiKey).filter_by(owner_email=email).all()
            assert [key.credit_limit_usd for key in keys] == ([] if cancelled else [Decimal("10")])


def test_redeem_delivers_new_key_without_saving_it_on_the_order() -> None:
    with TestClient(app) as client:
        email, owner = _new_owner()
        code = f"BILLING-{uuid4().hex.upper()}"
        with SessionLocal() as db:
            db.add(RelayRedeemCode(code=code, amount_usd=Decimal("5")))
            db.commit()

        redeemed = client.post("/api/v1/billing/redeem", headers=owner, json={"code": code})
        assert redeemed.status_code == 200
        assert redeemed.headers["cache-control"] == "no-store"
        with SessionLocal() as db:
            order = db.query(RelayTopupOrder).filter_by(user_email=email, payment_method="redeem_code").one()
            assert not order.issued_key_plaintext_once
            key = accounting.authenticate_key(db, redeemed.json()["plaintext_key"])
            assert key.id == order.target_key_id


def test_delayed_stripe_payment_credits_only_after_success(monkeypatch) -> None:
    webhook_secret = "whsec_billing_delayed_test"
    monkeypatch.setattr(settings, "stripe_webhook_secret", webhook_secret)
    with TestClient(app) as client:
        email, owner = _new_owner()
        order_no = f"TOP-{uuid4().hex.upper()}"
        session_id = f"cs_test_{uuid4().hex}"
        with SessionLocal() as db:
            db.add(
                RelayTopupOrder(
                    order_no=order_no,
                    user_email=email,
                    amount_usd=Decimal("10"),
                    payment_method="stripe_card",
                    gateway_mode="live",
                    provider_ref=session_id,
                )
            )
            db.commit()

        def checkout_event(event: str, payment_status: str) -> dict:
            checkout = {
                "id": session_id,
                "client_reference_id": order_no,
                "payment_status": payment_status,
                "currency": "usd",
                "amount_total": 1000,
            }
            content = json.dumps({"type": event, "data": {"object": checkout}}).encode()
            timestamp = str(int(time.time()))
            signature = hmac.new(webhook_secret.encode(), f"{timestamp}.".encode() + content, hashlib.sha256)
            response = client.post(
                "/api/v1/billing/webhook/stripe",
                content=content,
                headers={"Content-Type": "application/json", "Stripe-Signature": f"t={timestamp},v1={signature.hexdigest()}"},
            )
            assert response.status_code == 200, response.text
            return response.json()

        assert checkout_event("checkout.session.completed", "unpaid") == {"received": True, "ignored": "unpaid"}
        order_path = f"/api/v1/billing/orders/{order_no}"
        assert client.get(order_path, headers=owner).json()["status"] == "PENDING"
        assert checkout_event("checkout.session.async_payment_succeeded", "paid") == {"received": True}
        assert client.get(order_path, headers=owner).json()["status"] == "PAID"


def test_cache_telemetry_merge_savings_math_reconcile_and_endpoint() -> None:
    from datetime import timedelta
    from app.engine import adapters, pricing, reconcile
    from app.models import RelayUsageLog, utcnow

    # 1. Anthropic SSE non-zero merge: message_delta with 0/missing cache fields must NOT overwrite message_start
    anth_usage = adapters.UsageSummary()
    adapters.update_usage_from_sse_line(
        "anthropic",
        'data: {"type":"message_start","message":{"usage":{"input_tokens":500,"cache_creation_input_tokens":1500,"cache_read_input_tokens":8000}}}',
        anth_usage,
    )
    adapters.update_usage_from_sse_line(
        "anthropic",
        'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":320,"cache_read_input_tokens":0}}',
        anth_usage,
    )
    assert anth_usage.input_tokens == 500
    assert anth_usage.cache_creation_tokens == 1500
    assert anth_usage.cache_read_tokens == 8000
    assert anth_usage.output_tokens == 320

    # 2. OpenAI Chat & Responses cached_tokens extraction + disjoint uncached input_tokens
    chat_u = adapters.extract_usage_from_json(
        "openai",
        {"usage": {"prompt_tokens": 10000, "completion_tokens": 200, "prompt_tokens_details": {"cached_tokens": 7500}}},
    )
    assert chat_u.cache_read_tokens == 7500 and chat_u.input_tokens == 2500
    resp_u = adapters.extract_usage_from_json(
        "openai",
        {"usage": {"input_tokens": 4000, "output_tokens": 100, "input_tokens_details": {"cached_tokens": 3000}}},
    )
    assert resp_u.cache_read_tokens == 3000 and resp_u.input_tokens == 1000

    # Auto-injection of stream_options.include_usage for OpenAI chat streams
    rewritten, _, is_stream = adapters.maybe_remap_model(
        b'{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hi"}]}',
        None,
        protocol="openai",
        path="/v1/chat/completions",
    )
    assert is_stream and json.loads(rewritten)["stream_options"] == {"include_usage": True}

    # 3. Exact savings calculation: claude-sonnet-5-5 input=$3.0/1M, cache_read=$0.30/1M -> delta=$2.70/1M
    saved = pricing.calculate_cache_savings_usd(
        model="claude-sonnet-5-5",
        cache_read_tokens=1_000_000,
        protocol="anthropic",
        group_multiplier=Decimal("1.2"),
    )
    assert saved == Decimal("3.240000")

    # 4. Endpoint auth, empty state, cross-protocol hit rate <= 100%, period filters, and reconcile zero drift
    with TestClient(app) as client:
        assert client.get("/api/v1/billing/cache-savings").status_code == 401

        email, owner = _new_owner()
        empty_res = client.get("/api/v1/billing/cache-savings?days=30", headers=owner)
        assert empty_res.status_code == 200
        assert empty_res.json() == {
            "cache_hit_rate": 0.0,
            "total_cache_read_tokens": 0,
            "total_cache_creation_tokens": 0,
            "total_input_tokens": 0,
            "saved_amount_usd": 0.0,
            "period_days": 30,
        }

        with SessionLocal() as db:
            db.query(RelayUsageLog).delete()
            db.query(RelayApiKey).delete()
            key, _ = accounting.issue_relay_key(db, credit_limit_usd=Decimal("50"), owner_email=email)
            key_id = key.id
            db.commit()

            # Recent Anthropic request (within 7 days)
            assert accounting.reserve_credit(db, key_id, Decimal("0.5"), req_id="cs-req-1")
            cost1, up1 = pricing.calculate_costs(
                model="claude-sonnet-5-5", input_tokens=500, output_tokens=200,
                cache_creation_tokens=1500, cache_read_tokens=8000, db=db,
            )
            sav1 = pricing.calculate_cache_savings_usd(model="claude-sonnet-5-5", cache_read_tokens=8000, protocol="anthropic", db=db)
            accounting.settle_credit(
                db, key_id, actual_cost_usd=cost1, req_id="cs-req-1",
                usage_log=RelayUsageLog(
                    request_id="cs-req-1", api_key_id=key_id, protocol="anthropic", model="claude-sonnet-5-5",
                    input_tokens=500, output_tokens=200, cache_creation_tokens=1500, cache_read_tokens=8000,
                    cost_usd=cost1, upstream_cost_usd=up1, saved_amount_usd=sav1,
                ),
            )

            # Older OpenAI request (20 days ago -> included in 30d & all, excluded from 7d)
            assert accounting.reserve_credit(db, key_id, Decimal("0.5"), req_id="cs-req-2")
            cost2, up2 = pricing.calculate_costs(
                model="gpt-4o", input_tokens=2500, output_tokens=100, cache_read_tokens=7500, db=db,
            )
            sav2 = pricing.calculate_cache_savings_usd(model="gpt-4o", cache_read_tokens=7500, protocol="openai", db=db)
            accounting.settle_credit(
                db, key_id, actual_cost_usd=cost2, req_id="cs-req-2",
                usage_log=RelayUsageLog(
                    request_id="cs-req-2", api_key_id=key_id, protocol="openai", model="gpt-4o",
                    input_tokens=2500, output_tokens=100, cache_creation_tokens=0, cache_read_tokens=7500,
                    cost_usd=cost2, upstream_cost_usd=up2, saved_amount_usd=sav2,
                    created_at=utcnow() - timedelta(days=20),
                ),
            )

            # Reconciliation must report zero ledger drift (saved_amount_usd never alters billed ledger!)
            rec = reconcile.run_reconciliation(db, window_hours=24 * 30, notify_on_anomaly=False)
            assert rec["status"] == "OK"
            assert rec["anomalies"] == []

        r7 = client.get("/api/v1/billing/cache-savings?days=7", headers=owner)
        assert r7.status_code == 200
        d7 = r7.json()
        # 8000 / (500 + 1500 + 8000) = 80.0%
        assert d7["cache_hit_rate"] == 80.0
        assert d7["total_cache_read_tokens"] == 8000
        assert d7["total_cache_creation_tokens"] == 1500
        assert d7["total_input_tokens"] == 10000
        assert d7["saved_amount_usd"] == float(sav1)
        assert d7["period_days"] == 7

        r30 = client.get("/api/v1/billing/cache-savings?days=30", headers=owner)
        assert r30.status_code == 200
        d30 = r30.json()
        # (8000 + 7500) / (10000 + 10000) = 77.5%
        assert d30["cache_hit_rate"] == 77.5
        assert d30["total_cache_read_tokens"] == 15500
        assert d30["total_input_tokens"] == 20000
        assert 0.0 <= d30["cache_hit_rate"] <= 100.0
        assert abs(d30["saved_amount_usd"] - float(sav1 + sav2)) < 1e-6

        r_all = client.get("/api/v1/billing/cache-savings?days=all", headers=owner)
        assert r_all.status_code == 200 and r_all.json()["period_days"] == "all"
        assert client.get("/api/v1/billing/cache-savings?days=bad", headers=owner).status_code == 422
