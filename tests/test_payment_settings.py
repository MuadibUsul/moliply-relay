"""Operator-editable payment settings must work from the admin panel alone."""

from fastapi.testclient import TestClient

from app.config import settings
from app.database import SessionLocal, init_db
from app.main import app
from app.models import RelaySetting

import pytest


@pytest.fixture(autouse=True)
def _schema():
    init_db()
    yield


@pytest.fixture(autouse=True)
def _admin_password(monkeypatch):
    # Keep the credential stable regardless of other modules touching settings.
    monkeypatch.setattr(settings, "admin_username", "test-admin")
    monkeypatch.setattr(settings, "admin_password", "test-gateway-admin-local-only")

SETTINGS_PATH = "/api/v1/admin/relay/payment-settings"


def _admin(client: TestClient) -> dict[str, str]:
    response = client.post(
        "/api/v1/admin/login",
        json={"username": settings.admin_username, "password": settings.admin_password},
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


def _clear() -> None:
    with SessionLocal() as db:
        row = db.get(RelaySetting, "wise_checkout_json")
        if row is not None:
            db.delete(row)
            db.commit()


def test_wise_can_be_configured_entirely_from_admin(monkeypatch):
    monkeypatch.setattr(settings, "wise_payment_link", "")
    monkeypatch.setattr(settings, "wise_fixed_amount_usd", "")
    _clear()
    try:
        with TestClient(app) as client:
            headers = _admin(client)
            snap = client.get(SETTINGS_PATH, headers=headers)
            assert snap.status_code == 200, snap.text
            assert snap.json()["wise"]["live"] is False

            saved = client.post(f"{SETTINGS_PATH}/wise", headers=headers, json={
                "link": "https://wise.com/pay/business/moliply", "fixed_amount_usd": "",
            })
            assert saved.status_code == 200, saved.text
            assert saved.json()["wise"]["live"] is True
            assert saved.json()["wise"]["fixed_mode"] is False

            # The public checkout now advertises Wise without any env change.
            methods = client.get("/api/v1/billing/methods").json()
            assert any(m["id"] == "wise" for m in methods.get("methods", methods if isinstance(methods, list) else []))
    finally:
        _clear()


def test_fixed_link_requires_and_stores_amount(monkeypatch):
    monkeypatch.setattr(settings, "wise_payment_link", "")
    monkeypatch.setattr(settings, "wise_fixed_amount_usd", "")
    _clear()
    try:
        with TestClient(app) as client:
            headers = _admin(client)
            rejected = client.post(f"{SETTINGS_PATH}/wise", headers=headers, json={
                "link": "https://wise.com/pay/r/abc123", "fixed_amount_usd": "",
            })
            assert rejected.status_code == 422
            bad_host = client.post(f"{SETTINGS_PATH}/wise", headers=headers, json={
                "link": "https://example.com/pay", "fixed_amount_usd": "10",
            })
            assert bad_host.status_code == 422

            ok = client.post(f"{SETTINGS_PATH}/wise", headers=headers, json={
                "link": "https://wise.com/pay/r/abc123", "fixed_amount_usd": "12.5",
            })
            assert ok.status_code == 200
            assert ok.json()["wise"]["fixed_mode"] is True
            assert ok.json()["wise"]["fixed_amount_usd"] == "12.50"
    finally:
        _clear()


def test_clearing_hides_wise_again(monkeypatch):
    monkeypatch.setattr(settings, "wise_payment_link", "")
    monkeypatch.setattr(settings, "wise_fixed_amount_usd", "")
    _clear()
    try:
        with TestClient(app) as client:
            headers = _admin(client)
            client.post(f"{SETTINGS_PATH}/wise", headers=headers, json={
                "link": "https://wise.com/pay/business/moliply", "fixed_amount_usd": "",
            })
            cleared = client.post(f"{SETTINGS_PATH}/wise", headers=headers, json={"link": "", "fixed_amount_usd": ""})
            assert cleared.status_code == 200
            assert cleared.json()["wise"]["live"] is False
    finally:
        _clear()


def test_payment_settings_requires_admin():
    with TestClient(app) as client:
        assert client.get(SETTINGS_PATH).status_code == 401
