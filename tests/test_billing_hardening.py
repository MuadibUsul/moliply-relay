from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
import hashlib
import hmac
import json
from threading import Barrier
import time
from uuid import uuid4

from fastapi.testclient import TestClient

from app.config import settings
from app.crypto import create_jwt, decrypt_text
from app.database import SessionLocal
from app.engine import accounting
from app.main import app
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
