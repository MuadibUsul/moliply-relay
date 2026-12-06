import asyncio
import json
from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.crypto import decrypt_text, encrypt_text
from app.database import SessionLocal, init_db
from app.engine import accounting, credentials, patrol
from app.main import app
from app.models import RelayApiKey, RelayChannel, RelayCreditReservation, RelayGroup, RelayUsageLog, utcnow


_GROUP = "chatgpt-runtime-test"
_CHANNEL_TYPE = "chatgpt_subscription"
_MODEL = "gpt-6.1-sol"
_REQUEST = {
    "model": _MODEL, "input": [{"role": "user", "content": "hello"}],
    "stream": True, "store": False,
}


@pytest.fixture
def subscription(monkeypatch):
    for key, value in {
        "chatgpt_subscription_client_id": "oaiapp_runtime_test",
        "chatgpt_subscription_token_auth_method": "client_secret_basic",
        "chatgpt_subscription_client_secret": "test-secret",
        "chatgpt_subscription_group_slug": _GROUP,
        "patrol_enabled": False,
    }.items():
        monkeypatch.setitem(settings.__dict__, key, value)
    init_db()
    with SessionLocal() as db:
        db.add_all([
            RelayGroup(slug=_GROUP, name=_GROUP),
            RelayGroup(slug=f"{_GROUP}-outside", name="Outside", fallback_group=_GROUP),
        ])
        channels = [RelayChannel(
            name=f"ChatGPT runtime account {index}", protocol="openai", auth_type=_CHANNEL_TYPE,
            group_slug=_GROUP, base_url="https://api.openai.com/v1", priority=index,
            pool_tag="subscription-openai", models_json=[_MODEL], request_paths_json=["/v1/responses"],
            allowed_groups_json=["*"], status="ACTIVE", health_check_enabled=False,
            credentials_enc=encrypt_text(json.dumps({
                "subscription_subject": f"fixture-{index}", "access_token": f"access-{index}",
                "refresh_token": f"refresh-{index}", "client_id": "oaiapp_runtime_test",
                "token_url": "https://wrong.example/token", "extra_headers": {"X-Injected": "invalid"},
            })), token_expires_at=utcnow() + timedelta(hours=1),
        ) for index in (1, 2)]
        db.add_all(channels)
        inside_key, inside = accounting.issue_relay_key(db, credit_limit_usd=100, group_slug=_GROUP)
        outside_key, outside = accounting.issue_relay_key(db, credit_limit_usd=100, group_slug=f"{_GROUP}-outside")
        key_ids = (inside_key.id, outside_key.id)
        result = inside, outside, channels[0].id
        db.commit()
        try:
            yield result
        finally:
            db.rollback()
            db.query(RelayCreditReservation).filter(RelayCreditReservation.api_key_id.in_(key_ids)).delete(synchronize_session=False)
            db.query(RelayUsageLog).filter(RelayUsageLog.api_key_id.in_(key_ids)).delete(synchronize_session=False)
            db.query(RelayApiKey).filter(RelayApiKey.id.in_(key_ids)).delete(synchronize_session=False)
            db.query(RelayChannel).filter_by(group_slug=_GROUP).delete(synchronize_session=False)
            db.query(RelayGroup).filter(RelayGroup.slug.in_((_GROUP, f"{_GROUP}-outside"))).delete(synchronize_session=False)
            db.commit()


def test_chatgpt_routes_only_eligible_native_request(subscription, monkeypatch):
    inside, outside, _ = subscription
    sent = []

    async def send(client, request, **_kwargs):
        sent.append(request)
        assert client.trust_env is False
        return httpx.Response(200, request=request, headers={"Content-Type": "text/event-stream"}, content=(
            b'data: {"type":"response.completed","response":{"usage":{"input_tokens":12,"output_tokens":9}}}\n\n'
        ))

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    with TestClient(app) as client:
        outside_response = client.post("/v1/responses", json=_REQUEST, headers={"Authorization": f"Bearer {outside}"})
        # A plan-unsupported field is downgraded rather than rejected.
        tolerated = client.post("/v1/responses", json={**_REQUEST, "max_output_tokens": 100}, headers={"Authorization": f"Bearer {inside}"})
        response = client.post("/v1/responses?unexpected=value", json=_REQUEST, headers={
            "Authorization": f"Bearer {inside}", "OpenAI-Organization": "outside", "X-Injected": "caller", "User-Agent": "private-caller",
        })
    assert outside_response.status_code == 503
    assert tolerated.status_code == 200
    assert response.status_code == 200
    assert len(sent) == 2
    request = sent[0]
    assert "max_output_tokens" not in json.loads(request.content)
    request = sent[1]
    assert str(request.url) == "https://chatgpt.com/backend-api/codex/responses"
    assert request.headers["Authorization"] == "Bearer access-1"
    assert not (set(request.headers) & {"openai-organization", "x-injected"})
    assert request.headers["User-Agent"] != "private-caller"
    forwarded = json.loads(request.content)
    # A cache key is always stamped; everything else survives untouched.
    assert forwarded.pop("prompt_cache_key")
    assert forwarded == _REQUEST


def test_chatgpt_quota_stops_automatic_retry(subscription, monkeypatch):
    inside, _, _ = subscription
    sent = []

    async def send(_client, request, **_kwargs):
        sent.append(request.headers["Authorization"])
        return httpx.Response(429, request=request, headers={"Retry-After": "60", "X-Request-ID": "provider-request"}, json={
            "error": {"code": "subscription_sharing_usage_limit_exceeded", "message": "do not echo private payload"},
        })

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    with TestClient(app) as client:
        for attempt in range(2):
            r = client.post("/v1/responses", json=_REQUEST, headers={
                "Authorization": f"Bearer {inside}", "X-Session-ID": f"new-session-{attempt}",
            })
            assert r.status_code == 429
            assert r.json()["error"]["code"] == "subscription_sharing_usage_limit_exceeded"
            assert r.headers["Retry-After"] == "60"
            if attempt == 0:
                assert r.headers["X-Upstream-Request-ID"] == "provider-request"
            assert "private payload" not in r.text
    assert sent == ["Bearer access-1"]


def test_chatgpt_refresh_is_pinned_and_secret_is_not_stored(subscription, monkeypatch):
    _, _, channel_id = subscription

    async def post(client, url, data, auth):
        assert url == "https://auth.openai.com/api/accounts/oauth/token"
        assert client.trust_env is False
        assert isinstance(auth, httpx.BasicAuth)
        assert data == {
            "grant_type": "refresh_token", "refresh_token": "refresh-1", "resource": "https://api.openai.com/v1",
            "client_id": "oaiapp_runtime_test",
        }
        return httpx.Response(200, json={"access_token": "new-token", "refresh_token": "rotated", "expires_in": 3600})

    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    with SessionLocal() as db:
        channel = db.get(RelayChannel, channel_id)
        result = asyncio.run(credentials.resolve_channel_credential(db, channel, force_refresh=True))
        assert result.secret == "new-token"
        assert result.extra_headers == {}
        persisted = json.loads(decrypt_text(channel.credentials_enc))
        assert persisted["refresh_token"] == "rotated"
        assert "test-secret" not in json.dumps(persisted)


def test_chatgpt_failed_refresh_revokes_only_terminal_grant(subscription, monkeypatch):
    _, _, channel_id = subscription
    responses = iter((
        httpx.Response(503, json={"error": "temporarily_unavailable", "error_description": "super-secret"}),
        httpx.Response(400, json={"error": "invalid_grant", "error_description": "super-secret"}),
    ))
    upstream_calls = []

    async def post(_client, *_args, **_kwargs):
        upstream_calls.append("exchange")
        return next(responses)

    async def get(_client, *_args, **_kwargs):
        upstream_calls.append("catalog")
        raise AssertionError("Revoked credentials must not reach the catalog")

    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    monkeypatch.setattr(httpx.AsyncClient, "get", get)
    with SessionLocal() as db:
        channel = db.get(RelayChannel, channel_id)
        original = channel.credentials_enc
        with pytest.raises(credentials.CredentialRefreshUnavailable, match="rejected the renewal"):
            asyncio.run(credentials.resolve_channel_credential(db, channel, force_refresh=True))
        db.refresh(channel)
        assert channel.status == "ACTIVE" and channel.credentials_enc == original
        with pytest.raises(credentials.CredentialError, match="must be reauthorized"):
            asyncio.run(credentials.resolve_channel_credential(db, channel, force_refresh=True))
        db.refresh(channel)
        assert channel.status == "AUTH_EXPIRED" and channel.token_expires_at is None
        assert json.loads(decrypt_text(channel.credentials_enc)) == {
            "client_id": "oaiapp_runtime_test", "subscription_subject": "fixture-1",
        }
    probe = asyncio.run(patrol.probe_single_channel(SessionLocal, channel_id))
    assert probe["ok"] is False and probe["status"] == "AUTH_EXPIRED"
    assert upstream_calls == ["exchange", "exchange"]


def test_chatgpt_stream_quota_failure_stops_subsequent_plan_requests(subscription, monkeypatch):
    inside, _, channel_id = subscription
    attempts = []

    async def send(_client, request, **_kwargs):
        attempts.append(request)
        return httpx.Response(200, request=request, headers={"Content-Type": "text/event-stream"}, content=(
            b'data: {"type":"response.failed","response":{"error":{"code":"subscription_sharing_usage_limit_exceeded"}}}\n\n'
        ))

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    with TestClient(app) as client:
        assert client.post("/v1/responses", json=_REQUEST, headers={"Authorization": f"Bearer {inside}"}).status_code == 200
        limited = client.post("/v1/responses", json=_REQUEST, headers={"Authorization": f"Bearer {inside}"})
        assert limited.status_code == 429
        assert "Retry-After" not in limited.headers
    with SessionLocal() as db:
        assert credentials.chatgpt_subscription_limit_active(db.get(RelayChannel, channel_id))
    assert len(attempts) == 1
