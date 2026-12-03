from datetime import timedelta
from decimal import Decimal

from fastapi.testclient import TestClient
import pytest

from app.config import settings
from app.crypto import create_jwt, encrypt_text
from app.database import SessionLocal
from app.engine import accounting, credentials
from app.main import app
from app.models import RelayChannel, RelayUsageLog, utcnow


CHANNELS = "/api/v1/admin/relay/channels"


@pytest.fixture
def admin_client(monkeypatch):
    monkeypatch.setattr(settings, "patrol_enabled", False)
    token, _ = create_jwt(settings.admin_username, role="admin")
    with TestClient(app, headers={"Authorization": f"Bearer {token}"}) as client:
        yield client


def test_batch_retry_keeps_only_one_channel_for_each_key(admin_client):
    body = {
        "name_prefix": "Batch-Retry-Regression",
        "protocol": "openai",
        "base_url": "https://upstream.invalid/v1",
        "keys": ["synthetic-commercial-key"],
    }
    created = admin_client.post(f"{CHANNELS}/batch", json=body)
    assert created.status_code == 201
    retried = admin_client.post(f"{CHANNELS}/batch", json=body)
    assert retried.status_code == 201
    assert retried.json()["created_count"] == 0
    assert retried.json()["skipped_duplicates"] == 1
    assert retried.json()["channel_ids"] == []
    listed = admin_client.get(CHANNELS, params={"pool_tag": "batch-retry-regression"})
    assert [row["id"] for row in listed.json()["channels"]] == created.json()["channel_ids"]


def test_patch_rejects_unsafe_budget_and_non_boolean_reset(admin_client):
    created = admin_client.post(CHANNELS, json={
        "name": "Patch-Budget-Regression", "protocol": "openai",
        "base_url": "https://upstream.invalid", "api_key": "synthetic-commercial-key",
    })
    channel_id = created.json()["channel"]["id"]
    with SessionLocal() as db:
        db.get(RelayChannel, channel_id).used_budget_usd = Decimal("5")
        db.commit()

    for invalid in [{"cost_multiplier": "batch-sensitive-marker"}, {"reset_used_budget": "false"}]:
        result = admin_client.patch(f"{CHANNELS}/{channel_id}", json=invalid)
        assert result.status_code == 422
        assert "batch-sensitive-marker" not in result.text

    with SessionLocal() as db:
        assert db.get(RelayChannel, channel_id).used_budget_usd == Decimal("5")


def test_managed_subscription_cannot_be_redirected_or_enabled_after_disconnection(admin_client, monkeypatch):
    monkeypatch.setattr(settings, "chatgpt_subscription_client_id", "oaiapp_fixture")
    monkeypatch.setattr(settings, "chatgpt_subscription_group_slug", "owner-subscriptions")
    with SessionLocal() as db:
        channel = RelayChannel(
            name="Managed subscription admin regression", protocol="openai", auth_type="chatgpt_subscription",
            base_url="https://api.openai.com/v1", credentials_enc=encrypt_text('{"access_token":"local-test"}'),
            pool_tag="subscription-openai", group_slug="owner-subscriptions", request_paths_json=["/v1/responses"],
            status="DISABLED", used_budget_usd=Decimal("4.25"),
        )
        db.add(channel)
        db.commit()
        channel_id = channel.id

    path = f"{CHANNELS}/{channel_id}"
    for tampering in ({"base_url": "https://outside.invalid"}, {"credentials": {"access_token": "foreign"}},
                      {"allowed_groups": ["*"]}, {"request_paths": ["/v1/*"]}, {"name": "another-identity"}):
        assert admin_client.patch(path, json=tampering).status_code == 409
    assert admin_client.patch(path, json={"daily_budget_usd": 2}).status_code == 200
    assert admin_client.patch(path, json={"status": "ACTIVE"}).json()["channel"]["status"] == "ACTIVE"
    with SessionLocal() as db:
        row = db.get(RelayChannel, channel_id)
        row.last_error = credentials.CHATGPT_SUBSCRIPTION_LIMIT
        row.cooldown_until = utcnow() + timedelta(minutes=10)
        db.commit()
    channels = admin_client.get(CHANNELS, params={"pool_tag": "subscription-openai"}).json()["channels"]
    limited = next(channel for channel in channels if channel["id"] == channel_id)
    assert limited["subscription_limited"] is True and limited["subscription_retry_at"].endswith("Z")
    assert admin_client.patch(path, json={"status": "ACTIVE"}).status_code == 409
    bulk = admin_client.post(f"{CHANNELS}/bulk-action", json={"action": "enable", "channel_ids": [channel_id]})
    assert bulk.json()["skipped_subscription_limit"] == 1
    with SessionLocal() as db:
        row = db.get(RelayChannel, channel_id)
        row.status = "AUTH_EXPIRED"
        row.last_error = ""
        row.cooldown_until = None
        db.commit()
    assert admin_client.patch(path, json={"status": "DISABLED"}).json()["channel"]["status"] == "AUTH_EXPIRED"
    assert admin_client.patch(path, json={"status": "ACTIVE"}).status_code == 409

    disconnected = admin_client.post(f"{path}/disconnect-subscription")
    assert disconnected.status_code == 200
    data = disconnected.json()["channel"]
    assert data["status"] == "DISABLED" and data["subscription_connected"] is False
    assert admin_client.post(f"{path}/disconnect-subscription").status_code == 200
    assert admin_client.patch(path, json={"status": "ACTIVE"}).status_code == 409
    bulk = admin_client.post(f"{CHANNELS}/bulk-action", json={"action": "enable", "channel_ids": [channel_id]})
    assert bulk.json()["affected"] == 0
    with SessionLocal() as db:
        row = db.get(RelayChannel, channel_id)
        assert not row.credentials_enc and row.token_expires_at is None
        assert row.used_budget_usd == Decimal("4.25") and row.daily_budget_usd == Decimal("2")


@pytest.mark.parametrize("overrides", [
    {"name_prefix": None},
    {"keys": [{"token": "batch-sensitive-marker"}]},
    {"keys": ["label|"]},
    {"base_url": "https://batch-sensitive-marker@upstream.invalid/v1"},
    {"proxies": ["ftp://user:batch-sensitive-marker@proxy.invalid"]},
    {"auth_type": "gcp_service_account", "keys": ["batch-sensitive-marker"]},
    {"credentials_list": [{"access_token": "batch-sensitive-marker"}]},
])
def test_invalid_batch_cannot_create_channels_or_echo_secrets(admin_client, overrides):
    body = {
        "name_prefix": "Invalid-Batch-Regression",
        "protocol": "openai",
        "base_url": "https://upstream.invalid",
        "keys": ["batch-sensitive-marker"],
        **overrides,
    }
    response = admin_client.post(f"{CHANNELS}/batch", json=body)
    assert response.status_code == 422
    assert "batch-sensitive-marker" not in response.text
    listed = admin_client.get(CHANNELS, params={"pool_tag": "invalid-batch-regression"})
    assert listed.json()["channels"] == []


@pytest.mark.parametrize("action", ["disable", "reset_daily_usage", "delete_dead"])
def test_bulk_action_requires_an_explicit_scope(admin_client, action):
    response = admin_client.post(f"{CHANNELS}/bulk-action", json={"action": action, "pool_tag": "   "})
    assert response.status_code == 400


def test_circuit_reset_does_not_erase_daily_spend(admin_client):
    with SessionLocal() as db:
        row = RelayChannel(
            name="Circuit-Daily-Cap-Regression",
            protocol="openai",
            base_url="https://upstream.invalid",
            status="DAILY_CAP_REACHED",
            daily_used_usd=Decimal("0.25"),
            daily_budget_usd=Decimal("0.25"),
            daily_budget_date=utcnow().strftime("%Y-%m-%d"),
        )
        db.add(row)
        db.commit()
        channel_id = row.id

    result = admin_client.post(f"{CHANNELS}/bulk-action", json={"action": "reset_circuit", "channel_ids": [channel_id]})
    assert result.json()["affected"] == 0
    with SessionLocal() as db:
        assert db.get(RelayChannel, channel_id).daily_used_usd == Decimal("0.25")

    result = admin_client.post(f"{CHANNELS}/bulk-action", json={"action": "reset_daily_usage", "channel_ids": [channel_id]})
    assert result.json()["affected"] == 1
    with SessionLocal() as db:
        row = db.get(RelayChannel, channel_id)
        assert row.daily_used_usd == 0
        assert row.status == "ACTIVE"


def test_bulk_cleanup_preserves_usage_history_and_quota_capped_channels(admin_client):
    with SessionLocal() as db:
        channels = [
            RelayChannel(name=f"Cleanup-Regression-{i}", protocol="openai", base_url="https://upstream.invalid", status=status)
            for i, status in enumerate(["AUTH_EXPIRED", "QUOTA_EXHAUSTED", "DISABLED_BANNED"])
        ]
        db.add_all(channels)
        key, _ = accounting.issue_relay_key(db, credit_limit_usd=Decimal("1"))
        ids = [ch.id for ch in channels]
        db.add(RelayUsageLog(api_key_id=key.id, channel_id=ids[0], protocol="openai", model="synthetic", status_code=200))
        db.commit()

    result = admin_client.post(f"{CHANNELS}/bulk-action", json={"action": "delete_dead", "channel_ids": ids})
    assert result.json()["affected"] == 1
    assert result.json()["skipped_in_use"] == 1
    assert admin_client.delete(f"{CHANNELS}/{ids[0]}").status_code == 409
    with SessionLocal() as db:
        assert db.get(RelayChannel, ids[0]) is not None
        assert db.get(RelayChannel, ids[1]) is not None
        assert db.get(RelayChannel, ids[2]) is None
        assert db.query(RelayUsageLog).filter_by(channel_id=ids[0]).count() == 1
