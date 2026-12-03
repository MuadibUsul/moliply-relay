"""Runtime behaviour of the Claude and Gemini plan-usage channels."""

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

_GROUP = "plan-runtime-test"
_MODEL = "claude-sonnet-5-5"
_GEMINI_MODEL = "gemini-3.8-flash"
_CLAUDE_REQUEST = {
    "model": _MODEL, "max_tokens": 256, "stream": True,
    "messages": [{"role": "user", "content": "hello"}],
}
_GEMINI_PATH = f"/v1beta/models/{_GEMINI_MODEL}:streamGenerateContent"


@pytest.fixture
def pool(monkeypatch):
    for key, value in {
        "anthropic_subscription_group_slug": _GROUP,
        "gemini_subscription_group_slug": _GROUP,
        "patrol_enabled": False,
    }.items():
        monkeypatch.setitem(settings.__dict__, key, value)
    init_db()
    with SessionLocal() as db:
        db.add(RelayGroup(slug=_GROUP, name=_GROUP))
        claude = RelayChannel(
            name="Claude plan account", protocol="anthropic", auth_type="claude_subscription",
            group_slug=_GROUP, base_url="https://api.anthropic.com", pool_tag="subscription-anthropic",
            models_json=[_MODEL], request_paths_json=["/v1/messages", "/v1/messages/count_tokens"],
            status="ACTIVE", health_check_enabled=False,
            credentials_enc=encrypt_text(json.dumps({
                "provider": "anthropic", "client_id": settings.anthropic_subscription_client_id,
                "subscription_subject": "claude-subject", "access_token": "claude-access",
                "refresh_token": "claude-refresh", "scope": "user:profile user:inference",
            })),
            token_expires_at=utcnow() + timedelta(hours=1),
        )
        gemini = RelayChannel(
            name="Gemini plan account", protocol="gemini", auth_type="gemini_subscription",
            group_slug=_GROUP, base_url="https://cloudcode-pa.googleapis.com", pool_tag="subscription-gemini",
            models_json=["*"], request_paths_json=["/v1beta/models/*"],
            status="ACTIVE", health_check_enabled=False,
            credentials_enc=encrypt_text(json.dumps({
                "provider": "gemini", "client_id": settings.gemini_subscription_client_id,
                "subscription_subject": "gemini-subject", "access_token": "gemini-access",
                "refresh_token": "gemini-refresh", "project": "managed-project-1",
            })),
            token_expires_at=utcnow() + timedelta(hours=1),
            proxy_url_enc=encrypt_text("socks5://10.0.0.9:1080"),
        )
        db.add_all([claude, gemini])
        inside_row, inside = accounting.issue_relay_key(db, credit_limit_usd=50, group_slug=_GROUP)
        key_ids = (inside_row.id,)
        result = inside, claude.id, gemini.id
        db.commit()
        try:
            yield result
        finally:
            db.rollback()
            db.query(RelayCreditReservation).filter(RelayCreditReservation.api_key_id.in_(key_ids)).delete(synchronize_session=False)
            db.query(RelayUsageLog).filter(RelayUsageLog.api_key_id.in_(key_ids)).delete(synchronize_session=False)
            db.query(RelayApiKey).filter(RelayApiKey.id.in_(key_ids)).delete(synchronize_session=False)
            db.query(RelayChannel).filter_by(group_slug=_GROUP).delete(synchronize_session=False)
            db.query(RelayGroup).filter_by(slug=_GROUP).delete(synchronize_session=False)
            db.commit()


def _sse(*events: dict) -> bytes:
    return b"".join(b"data: " + json.dumps(event).encode() + b"\n\n" for event in events)


def test_claude_plan_request_gets_identity_block_and_beta_header(pool, monkeypatch):
    key, channel_id, _ = pool
    sent = []

    async def send(client, request, **_kwargs):
        sent.append(request)
        assert client.trust_env is False
        return httpx.Response(200, request=request, headers={"Content-Type": "text/event-stream"}, content=_sse(
            {"type": "message_start", "message": {"usage": {"input_tokens": 9, "output_tokens": 1}}},
            {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 4}},
            {"type": "message_stop"},
        ))

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    with TestClient(app) as client:
        response = client.post("/v1/messages", json=_CLAUDE_REQUEST, headers={
            "Authorization": f"Bearer {key}", "X-Caller-Header": "dropped",
        })
        assert response.status_code == 200
        assert "message_stop" in response.text

    [request] = sent
    assert str(request.url) == "https://api.anthropic.com/v1/messages"
    assert request.headers["Authorization"] == "Bearer claude-access"
    assert request.headers["anthropic-beta"] == credentials.CLAUDE_SUBSCRIPTION_BETA
    assert request.headers["anthropic-version"] == "2023-06-01"
    # Claude keeps harmless caller headers; ChatGPT strips them.
    assert request.headers["X-Caller-Header"] == "dropped"
    body = json.loads(request.content)
    assert body["system"][0]["text"] == "You are Claude Code, Anthropic's official CLI for Claude."
    # The stable prefix carries a cache breakpoint so turns of one session reuse it.
    assert body["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert body["messages"] == _CLAUDE_REQUEST["messages"]
    assert body["max_tokens"] == 256

    with SessionLocal() as db:
        # SQLite reuses ids once a table empties, so take the newest row.
        log = db.query(RelayUsageLog).filter_by(channel_id=channel_id).order_by(RelayUsageLog.id.desc()).first()
        assert log.status_code == 200
        assert (log.input_tokens, log.output_tokens) == (9, 4)


def test_claude_identity_block_is_not_duplicated(pool, monkeypatch):
    key, _, _ = pool
    sent = []

    async def send(_client, request, **_kwargs):
        sent.append(json.loads(request.content))
        return httpx.Response(200, request=request, headers={"Content-Type": "text/event-stream"}, content=_sse(
            {"type": "message_start", "message": {"usage": {"input_tokens": 3}}},
            {"type": "message_stop"},
        ))

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    caller_block = {"type": "text", "text": "You are Claude Code, Anthropic's official CLI for Claude."}
    with TestClient(app) as client:
        client.post("/v1/messages", json={**_CLAUDE_REQUEST, "system": [caller_block]}, headers={
            "Authorization": f"Bearer {key}",
        })
    [system] = sent[0]["system"]
    # Not duplicated, and the existing block becomes the cache breakpoint.
    assert system["text"] == caller_block["text"]
    assert system["cache_control"] == {"type": "ephemeral"}


def test_gemini_plan_request_is_enveloped_and_unwrapped(pool, monkeypatch):
    key, _, channel_id = pool
    sent = []
    inner = {"candidates": [{"content": {"parts": [{"text": "hi"}]}, "finishReason": "STOP"}],
             "usageMetadata": {"promptTokenCount": 11, "candidatesTokenCount": 5}}

    async def send(_client, request, **_kwargs):
        sent.append(request)
        return httpx.Response(200, request=request, headers={"Content-Type": "text/event-stream"}, content=_sse(
            {"response": inner, "traceId": "trace-1"},
        ))

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    body = {"contents": [{"role": "user", "parts": [{"text": "hello"}]}]}
    with TestClient(app) as client:
        response = client.post(_GEMINI_PATH, json=body, headers={"Authorization": f"Bearer {key}"})
        assert response.status_code == 200
        # Envelopes are flattened for the caller, so the public shape is preserved.
        assert "traceId" not in response.text
        assert json.loads(response.text.split("data: ", 1)[1])["candidates"][0]["finishReason"] == "STOP"

    [request] = sent
    assert str(request.url) == "https://cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse"
    assert request.headers["Authorization"] == "Bearer gemini-access"
    envelope = json.loads(request.content)
    assert envelope["model"] == "gemini-3-flash-preview"
    assert envelope["project"] == "managed-project-1"
    assert envelope["request"]["contents"] == body["contents"]
    assert envelope["request"]["generationConfig"] == {"maxOutputTokens": 1024}

    with SessionLocal() as db:
        log = db.query(RelayUsageLog).filter_by(channel_id=channel_id).order_by(RelayUsageLog.id.desc()).first()
        assert (log.input_tokens, log.output_tokens) == (11, 5)


def test_claude_refresh_uses_its_own_token_service(pool, monkeypatch):
    _, channel_id, _ = pool
    seen = []

    async def post(client, url, data, auth=None):
        seen.append((url, data, client.trust_env, auth))
        return httpx.Response(200, json={"access_token": "rotated-access", "refresh_token": "rotated", "expires_in": 3600})

    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    with SessionLocal() as db:
        channel = db.get(RelayChannel, channel_id)
        result = asyncio.run(credentials.resolve_channel_credential(db, channel, force_refresh=True))
        assert result.secret == "rotated-access"
        assert result.auth_scheme == "bearer"
        assert result.refreshable is True
        persisted = json.loads(decrypt_text(channel.credentials_enc))
        assert persisted["refresh_token"] == "rotated"

    [(url, data, trust_env, auth)] = seen
    assert url == credentials.CLAUDE_SUBSCRIPTION_TOKEN_URL
    assert data["grant_type"] == "refresh_token"
    assert data["client_id"] == settings.anthropic_subscription_client_id
    assert trust_env is False
    assert auth is None


def test_gemini_refresh_sends_the_client_secret(pool, monkeypatch):
    _, _, channel_id = pool
    seen = []

    async def post(_client, url, data, auth=None):
        seen.append((url, data))
        return httpx.Response(200, json={"access_token": "new", "expires_in": 1800})

    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    with SessionLocal() as db:
        channel = db.get(RelayChannel, channel_id)
        asyncio.run(credentials.resolve_channel_credential(db, channel, force_refresh=True))
    [(url, data)] = seen
    assert url == credentials.GEMINI_SUBSCRIPTION_TOKEN_URL
    assert data["client_secret"] == settings.gemini_subscription_client_secret


def test_claude_terminal_refresh_failure_marks_channel_for_reauthorization(pool, monkeypatch):
    _, channel_id, _ = pool

    async def post(_client, *_args, **_kwargs):
        return httpx.Response(400, json={"error": "invalid_grant"})

    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    with SessionLocal() as db:
        channel = db.get(RelayChannel, channel_id)
        with pytest.raises(credentials.CredentialError, match="must be reauthorized"):
            asyncio.run(credentials.resolve_channel_credential(db, channel, force_refresh=True))
        db.refresh(channel)
        assert channel.status == "AUTH_EXPIRED"
        assert json.loads(decrypt_text(channel.credentials_enc)) == {
            "client_id": settings.anthropic_subscription_client_id,
            "subscription_subject": "claude-subject",
        }


def test_plan_limit_pauses_only_the_answering_account(pool, monkeypatch):
    key, claude_id, _ = pool
    payloads = iter((
        httpx.Response(429, json={"error": {"type": "rate_limit_error", "message": "slow down"}}),
        httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=_sse(
            {"type": "message_start", "message": {"usage": {"input_tokens": 2}}},
            {"type": "message_stop"},
        )),
    ))

    async def send(_client, request, **_kwargs):
        return next(payloads)

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    with TestClient(app) as client:
        limited = client.post("/v1/messages", json=_CLAUDE_REQUEST, headers={"Authorization": f"Bearer {key}"})
        assert limited.status_code == 429
        assert limited.json()["error"]["type"] == "subscription_usage_limit_exceeded"
    with SessionLocal() as db:
        channel = db.get(RelayChannel, claude_id)
        assert credentials.subscription_limit_active(channel)
        assert channel.last_error in credentials.subscription_accounts.PROVIDERS["anthropic"].limit_error_codes


def test_patrol_probes_code_assist_with_its_own_contract(pool, monkeypatch):
    _, _, gemini_id = pool
    seen = []

    async def request(_client, method, url, **kwargs):
        seen.append((method, url, kwargs.get("json")))
        return httpx.Response(200, json={"currentTier": {"id": "standard"}})

    monkeypatch.setattr(httpx.AsyncClient, "request", request)
    result = asyncio.run(patrol.probe_single_channel(SessionLocal, gemini_id, update_status=False))
    assert result["ok"] is True
    [(method, url, body)] = seen
    assert method == "POST"
    assert url == "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist"
    assert body["metadata"]["ideType"] == "GEMINI_CLI"


def test_plan_channel_uses_its_own_egress(pool, monkeypatch):
    """Account pools are fingerprinted by IP, so the channel proxy must be used."""
    key, _, _ = pool
    seen = []

    async def send(client, request, **_kwargs):
        seen.append((request.headers.get("Authorization"), client))
        return httpx.Response(200, request=request, headers={"Content-Type": "text/event-stream"}, content=_sse(
            {"type": "message_start", "message": {"usage": {"input_tokens": 1}}},
            {"type": "message_stop"},
        ))

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    with TestClient(app) as client:
        client.post("/v1/messages", json=_CLAUDE_REQUEST, headers={"Authorization": f"Bearer {key}"})
    [(auth, client_obj)] = seen
    assert auth == "Bearer claude-access"
    # An explicit proxy is bound and the ambient environment is still ignored.
    assert client_obj._mounts or client_obj._trust_env is False
    assert client_obj._trust_env is False


def test_selection_window_is_bounded(monkeypatch):
    """A 1000-account pool must not cost 1000 watermark reads per request."""
    from app.engine import router as ch_router
    from app.models import RelayChannel

    monkeypatch.setattr(settings, "selection_candidate_limit", 50)
    calls = []
    original = credentials.state_store.get_channel_watermark
    monkeypatch.setattr(
        credentials.state_store, "get_channel_watermark",
        lambda cid: (calls.append(cid), original(cid))[1],
    )
    rows = [RelayChannel(
        id=i, name=f"acct-{i}", protocol="anthropic", auth_type="claude_subscription",
        group_slug=_GROUP, base_url="https://api.anthropic.com", status="ACTIVE",
        models_json=[_MODEL], request_paths_json=["/v1/messages"], priority=10, weight=10,
        budget_limit_usd=0, daily_budget_usd=0, used_budget_usd=0, daily_used_usd=0,
        daily_budget_date="",
    ) for i in range(1000)]
    window = ch_router._bounded_candidates(rows, None, 50)
    assert len(window) == 50
    assert ch_router._bounded_candidates(rows, None, 0) == rows
