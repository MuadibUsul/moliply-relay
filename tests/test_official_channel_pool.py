import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.crypto import create_jwt, decrypt_text
from app.database import SessionLocal
from app.main import app
from app.models import RelayChannel, RelayGroup


POOL = "/api/v1/admin/relay/channels/official-pool"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(settings, "patrol_enabled", False)
    token, _ = create_jwt(settings.admin_username, role="admin")
    with TestClient(app, headers={"Authorization": f"Bearer {token}"}) as client:
        yield client


def _mock_catalog(monkeypatch, handler):
    original = httpx.AsyncClient

    def mock_client(**kwargs):
        assert kwargs["follow_redirects"] is False
        assert kwargs["trust_env"] is False
        return original(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", mock_client)


@pytest.mark.parametrize("provider, host, path, header, code, list_field, id_field, upstream_id", [
    ("openai", "api.openai.com", "/v1/models", "authorization", "openai", "data", "id", "gpt-test"),
    ("anthropic", "api.anthropic.com", "/v1/models", "x-api-key", "claude", "data", "id", "claude-test"),
    ("gemini", "generativelanguage.googleapis.com", "/v1beta/models", "x-goog-api-key", "gemini", "models", "name", "models/gemini-test"),
])
def test_catalog_for_correct_vendor_creates_encrypted_paused_channel(
    client, monkeypatch, provider, host, path, header, code, list_field, id_field, upstream_id,
):
    group_slug = f"private-official-test-{code}"
    with SessionLocal() as db:
        db.add(RelayGroup(slug=group_slug, name="Private official pool"))
        db.commit()

    secret = f"synthetic-official-test-{code}"

    def catalog(request):
        assert request.method == "GET"
        assert request.url.scheme == "https"
        assert request.url.host == host
        assert request.url.path == path
        expected_auth = f"Bearer {secret}" if provider == "openai" else secret
        assert request.headers[header] == expected_auth
        if provider == "anthropic":
            assert request.headers["anthropic-version"] == "2023-06-01"
        assert secret not in str(request.url)
        return httpx.Response(200, json={list_field: [{id_field: upstream_id}, {id_field: "*"}, {id_field: f"model-{secret}"}]})

    _mock_catalog(monkeypatch, catalog)
    result = client.post(POOL, json={"provider": provider, "keys": [secret], "group_slug": group_slug, "daily_budget_usd": 2.5})
    assert result.status_code == 201
    assert secret not in result.text
    data = result.json()
    assert data["provider"] == provider
    assert data["pool_tag"] == f"official-{code}-{group_slug}"
    assert data["created_count"] == 1
    assert data["skipped_duplicates"] == 0
    assert data["failed"] == []
    with SessionLocal() as db:
        channel = db.get(RelayChannel, data["channel_ids"][0])
        assert channel.status == "DISABLED"
        assert channel.group_slug == group_slug
        assert channel.allowed_groups_json == []
        assert channel.api_key_enc != secret
        assert decrypt_text(channel.api_key_enc) == secret
        assert channel.models_json == [upstream_id.removeprefix("models/")]
        assert channel.daily_budget_usd == 2.5


def test_mixed_import_skips_duplicates_maps_failures_and_does_not_activate_a_retried_key(client, monkeypatch):
    received = []

    def catalog(request):
        key = request.headers["authorization"].split(" ", 1)[1]
        received.append(key)
        if key == "private-http-401":
            return httpx.Response(401, json={"error": key})
        if key == "private-network-error":
            raise httpx.ConnectError(key, request=request)
        if key == "private-empty-catalog":
            return httpx.Response(200, json={"data": []})
        if key == "private-redirect":
            return httpx.Response(302, headers={"Location": "https://example.invalid"})
        return httpx.Response(200, json={"data": [{"id": "gpt-test"}]})

    _mock_catalog(monkeypatch, catalog)
    raw_keys = [" ", "private-valid-pool", "private-http-401", "private-valid-pool", "private-network-error", "bad|format", "private-empty-catalog", "private-redirect"]
    body = {"provider": "openai", "keys": raw_keys, "group_slug": "default"}
    first = client.post(POOL, json=body)
    assert first.status_code == 201
    assert all(key not in first.text for key in raw_keys if key.strip())
    assert set(received) == {"private-valid-pool", "private-http-401", "private-network-error", "private-empty-catalog", "private-redirect"}
    data = first.json()
    assert data["created_count"] == 1
    assert data["skipped_duplicates"] == 1
    assert data["failed"] == [
        {"line": 3, "code": "invalid_key"},
        {"line": 5, "code": "network_error"},
        {"line": 6, "code": "invalid_key_format"},
        {"line": 7, "code": "no_models"},
        {"line": 8, "code": "upstream_rejected"},
    ]

    received.clear()
    second = client.post(POOL, json={**body, "keys": ["private-valid-pool", "private-second-valid-key"], "activate": True})
    assert second.status_code == 201
    assert second.json()["skipped_duplicates"] == 1
    assert received == ["private-second-valid-key"]
    with SessionLocal() as db:
        assert db.get(RelayChannel, data["channel_ids"][0]).status == "DISABLED"
        assert db.get(RelayChannel, second.json()["channel_ids"][0]).status == "ACTIVE"


def test_official_import_requires_admin_existing_group_and_safe_raw_keys(client, monkeypatch):
    def no_catalog_allowed(_):
        pytest.fail("Unexpected upstream catalog request")

    _mock_catalog(monkeypatch, no_catalog_allowed)
    body = {"provider": "openai", "keys": ["pool-validation-private"], "group_slug": "not-a-relay-group"}
    assert TestClient(app).post(POOL, json=body).status_code == 401
    result = client.post(POOL, json=body)
    assert result.status_code == 422
    assert "pool-validation-private" not in result.text
    result = client.post(POOL, json={**body, "group_slug": "default", "keys": [{"private": "pool-validation-private"}]})
    assert result.status_code == 422
    assert "pool-validation-private" not in result.text
    result = client.post(POOL, json={**body, "group_slug": "default", "activate": "yes"})
    assert result.status_code == 422
    assert "pool-validation-private" not in result.text
