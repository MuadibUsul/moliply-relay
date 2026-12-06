"""Transparency (any protocol shape works) and prompt-cache affinity."""

import json
from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.crypto import encrypt_text
from app.database import SessionLocal, init_db
from app.engine import accounting, adapters, credentials
from app.main import app
from app.models import RelayApiKey, RelayChannel, RelayCreditReservation, RelayGroup, RelayUsageLog, utcnow

_GROUP = "plan-bridge-test"
_MODEL = "gpt-6.1-sol"


@pytest.fixture
def pool(monkeypatch):
    for key, value in {
        "chatgpt_subscription_client_id": "oaiapp_bridge_test",
        "chatgpt_subscription_token_auth_method": "none",
        "chatgpt_subscription_group_slug": _GROUP,
        "patrol_enabled": False,
    }.items():
        monkeypatch.setitem(settings.__dict__, key, value)
    init_db()
    with SessionLocal() as db:
        db.add(RelayGroup(slug=_GROUP, name=_GROUP))
        db.add_all([
            RelayChannel(
                name=f"plan account {i}", protocol="openai", auth_type="chatgpt_subscription",
                group_slug=_GROUP, base_url="https://api.openai.com/v1", pool_tag="subscription-openai",
                models_json=[_MODEL], request_paths_json=["/v1/responses"], status="ACTIVE",
                health_check_enabled=False, priority=i,
                credentials_enc=encrypt_text(json.dumps({
                    "subscription_subject": f"subject-{i}", "access_token": f"access-{i}",
                    "refresh_token": f"refresh-{i}", "client_id": "oaiapp_bridge_test",
                })),
                token_expires_at=utcnow() + timedelta(hours=1),
            ) for i in (1, 2)
        ])
        key_row, key = accounting.issue_relay_key(db, credit_limit_usd=100, group_slug=_GROUP)
        key_ids = (key_row.id,)
        db.commit()
        try:
            yield key
        finally:
            db.rollback()
            db.query(RelayCreditReservation).filter(RelayCreditReservation.api_key_id.in_(key_ids)).delete(synchronize_session=False)
            db.query(RelayUsageLog).filter(RelayUsageLog.api_key_id.in_(key_ids)).delete(synchronize_session=False)
            db.query(RelayApiKey).filter(RelayApiKey.id.in_(key_ids)).delete(synchronize_session=False)
            db.query(RelayChannel).filter_by(group_slug=_GROUP).delete(synchronize_session=False)
            db.query(RelayGroup).filter_by(slug=_GROUP).delete(synchronize_session=False)
            db.commit()


def _sse(*events: dict) -> bytes:
    return b"".join(b"data: " + json.dumps(e).encode() + b"\n\n" for e in events)


def test_chat_completions_is_translated_and_reemitted(pool, monkeypatch):
    sent = []

    async def send(_client, request, **_kwargs):
        sent.append(request)
        return httpx.Response(200, request=request, headers={"Content-Type": "text/event-stream"}, content=_sse(
            {"type": "response.created", "response": {"id": "resp_1"}},
            {"type": "response.output_text.delta", "delta": "Hel"},
            {"type": "response.output_text.delta", "delta": "lo"},
            {"type": "response.completed", "response": {"id": "resp_1", "usage": {"input_tokens": 7, "output_tokens": 2}}},
        ))

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    body = {
        "model": _MODEL, "stream": True,
        "messages": [
            {"role": "system", "content": "be brief"},
            {"role": "user", "content": "hi"},
        ],
    }
    with TestClient(app) as client:
        response = client.post("/v1/chat/completions", json=body, headers={"Authorization": f"Bearer {pool}"})
        assert response.status_code == 200
        # Caller stays on its own protocol the whole way.
        assert response.text.rstrip().endswith("data: [DONE]")
        assert "response.output_text" not in response.text
        chunks = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: ") and line[6:] != "[DONE]"]
        text = "".join(c["choices"][0]["delta"].get("content") or "" for c in chunks)
        assert text == "Hello"
        assert chunks[0]["choices"][0]["delta"]["role"] == "assistant"
        assert chunks[-1]["choices"][0]["finish_reason"] == "stop"
        # Usage is translated into chat accounting shape.
        assert chunks[-1]["usage"]["prompt_tokens"] == 7

    [request] = sent
    assert str(request.url) == "https://chatgpt.com/backend-api/codex/responses"
    envelope = json.loads(request.content)
    assert envelope["stream"] is True and envelope["store"] is False
    # The system turn is folded up into instructions, leaving pure input items.
    assert envelope["instructions"] == "be brief"
    assert envelope["input"] == [{"role": "user", "content": [{"type": "input_text", "text": "hi"}]}]


def test_chat_bridge_translates_tools(pool, monkeypatch):
    sent = []

    async def send(_client, request, **_kwargs):
        sent.append(json.loads(request.content))
        return httpx.Response(200, request=request, headers={"Content-Type": "text/event-stream"}, content=_sse(
            {"type": "response.output_item.added", "item": {"type": "function_call", "call_id": "call_1", "name": "lookup"}},
            {"type": "response.function_call_arguments.delta", "item_id": "call_1", "delta": '{"q":1}'},
            {"type": "response.completed", "response": {"usage": {"input_tokens": 3, "output_tokens": 4}}},
        ))

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    body = {
        "model": _MODEL, "stream": True,
        "messages": [{"role": "user", "content": "find it"}],
        "tools": [{"type": "function", "function": {"name": "lookup", "parameters": {"type": "object"}}}],
        "tool_choice": "auto",
    }
    with TestClient(app) as client:
        response = client.post("/v1/chat/completions", json=body, headers={"Authorization": f"Bearer {pool}"})
        chunks = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: ") and line[6:] != "[DONE]"]
    call = next(c for c in chunks if c["choices"][0]["delta"].get("tool_calls"))
    assert call["choices"][0]["delta"]["tool_calls"][0]["function"]["name"] == "lookup"
    assert chunks[-1]["choices"][0]["finish_reason"] == "tool_calls"

    [envelope] = sent
    assert envelope["tools"][0]["name"] == "lookup"
    assert envelope["tool_choice"] == "auto"


def test_cache_key_is_stable_per_session_and_varies_between_them(pool, monkeypatch):
    keys = []

    async def send(_client, request, **_kwargs):
        keys.append(json.loads(request.content)["prompt_cache_key"])
        return httpx.Response(200, request=request, headers={"Content-Type": "text/event-stream"}, content=_sse(
            {"type": "response.output_text.delta", "delta": "ok"},
            {"type": "response.completed", "response": {"usage": {"input_tokens": 1, "output_tokens": 1}}},
        ))

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    body = {"model": _MODEL, "messages": [{"role": "user", "content": "hi"}]}
    with TestClient(app) as client:
        for session in ("s1", "s1", "s2"):
            client.post("/v1/chat/completions", json=body, headers={
                "Authorization": f"Bearer {pool}", "X-Session-Id": session,
            })
    assert keys[0] == keys[1]
    assert keys[0] != keys[2]
    assert all(len(k) == adapters.MAX_CACHE_KEY for k in keys)


def test_session_fp_separates_plan_stickies(pool, monkeypatch):
    """Two sessions must not collapse onto one account sticky slot."""
    from app.engine import router as ch_router
    from app.engine.state_store import state_store
    from app.engine.router import reset_router_state

    reset_router_state()
    provider = credentials.subscription_accounts.PROVIDERS["openai"]
    with SessionLocal() as db:
        first = ch_router.select_channel_with_slot(
            db, protocol="openai", model=_MODEL, api_key_id=1, path="/v1/responses",
            group_slug=_GROUP, session_fp="sess-a", req_id="r1", managed_provider=provider,
        )
        second = ch_router.select_channel_with_slot(
            db, protocol="openai", model=_MODEL, api_key_id=1, path="/v1/responses",
            group_slug=_GROUP, session_fp="sess-b", req_id="r2", managed_provider=provider,
        )
    assert first is not None and second is not None
    key_a = state_store.sticky_key(_GROUP, "k1", _MODEL, "openai-plan:sess-a")
    key_b = state_store.sticky_key(_GROUP, "k1", _MODEL, "openai-plan:sess-b")
    assert key_a != key_b
    ch_router.release_channel_slot(first[0].id, first[1])
    ch_router.release_channel_slot(second[0].id, second[1])


def test_plan_downgrade_drops_unsupported_and_folds_system():
    body = json.dumps({
        "model": _MODEL, "temperature": 0.3, "user": "u",
        "input": [{"role": "system", "content": "be brief"}, {"role": "user", "content": "hi"}],
        "tools": [{"type": "mcp"}, {"type": "web_search_preview"}],
    }).encode()
    out, _ = adapters.prepare_chatgpt_subscription_request(body, cache_seed="seed")
    parsed = json.loads(out)
    assert "temperature" not in parsed and "user" not in parsed
    assert parsed["instructions"] == "be brief"
    assert parsed["input"] == [{"role": "user", "content": "hi"}]
    assert "tools" not in parsed
    assert parsed["prompt_cache_key"]


def test_gemini_envelope_carries_session_id():
    out, _ = adapters.prepare_gemini_subscription_request(
        json.dumps({"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}).encode(),
        "gemini-3.8-flash", "proj-1", session_id="fp-1",
    )
    assert json.loads(out)["session_id"] == "fp-1"
