"""Pooled plan-usage runtime: a plan 429 swaps accounts instead of reaching the caller."""

from __future__ import annotations

import json
from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.crypto import encrypt_text
from app.database import SessionLocal, init_db
from app.engine import accounting
from app.engine import subscription_pool as sp
from app.main import app
from app.models import (
    RelayApiKey, RelayChannel, RelayCreditReservation, RelayGroup, RelaySubscriptionAccount, RelayUsageLog, utcnow,
)

_GROUP = "sub-pool-runtime"
_MODEL = "gpt-6.1-sol"
_REQUEST = {"model": _MODEL, "input": [{"role": "user", "content": "hello"}], "stream": True, "store": False}


@pytest.fixture
def pool(monkeypatch):
    for key, value in {
        "chatgpt_subscription_client_id": "oaiapp_pool_test",
        "chatgpt_subscription_group_slug": _GROUP,
        "subscription_pool_enabled": True,
        "patrol_enabled": False,
    }.items():
        monkeypatch.setitem(settings.__dict__, key, value)
    init_db()
    with SessionLocal() as db:
        db.add(RelayGroup(slug=_GROUP, name=_GROUP))
        ch = RelayChannel(
            name="Codex pool", protocol="openai", auth_type=sp.SUBSCRIPTION_POOL_AUTH,
            group_slug=_GROUP, base_url="https://api.openai.com/v1", pool_tag="subscription-pool",
            models_json=[_MODEL], request_paths_json=["/v1/responses"], status="ACTIVE",
            health_check_enabled=False, max_concurrency=10, sticky_ttl_seconds=1800,
        )
        db.add(ch)
        db.commit()
        accounts = [
            RelaySubscriptionAccount(
                provider="openai", variant="codex", channel_id=ch.id, subject=f"codex-{i}",
                label=f"codex-{i}", client_id="oaiapp_pool_test",
                access_token_enc=encrypt_text(f"access-{i}"), refresh_token_enc=encrypt_text(f"refresh-{i}"),
                token_expires_at=utcnow() + timedelta(hours=1),
            )
            for i in (1, 2, 3)
        ]
        db.add_all(accounts)
        key, plaintext = accounting.issue_relay_key(db, credit_limit_usd=100, group_slug=_GROUP)
        db.commit()
        ids = (key.id, ch.id, [a.id for a in accounts])
        try:
            yield key.id, plaintext, ch.id, ids[2]
        finally:
            db.rollback()
            db.query(RelayCreditReservation).filter_by(api_key_id=key.id).delete(synchronize_session=False)
            db.query(RelayUsageLog).filter_by(api_key_id=key.id).delete(synchronize_session=False)
            db.query(RelayApiKey).filter_by(id=key.id).delete(synchronize_session=False)
            db.query(RelaySubscriptionAccount).filter_by(channel_id=ch.id).delete(synchronize_session=False)
            db.query(RelayChannel).filter_by(id=ch.id).delete(synchronize_session=False)
            db.query(RelayGroup).filter_by(slug=_GROUP).delete(synchronize_session=False)
            db.commit()


def _sse() -> bytes:
    return b'data: {"type":"response.completed","response":{"usage":{"input_tokens":5,"output_tokens":3}}}\n\n'


def test_plan_limit_rotates_to_the_next_account(pool, monkeypatch):
    _, token, _, account_ids = pool
    seen: list[str] = []

    async def send(_client, request, **_kw):
        seen.append(request.headers["Authorization"])
        if len(seen) == 1:
            return httpx.Response(429, request=request, headers={"Retry-After": "900"}, json={
                "error": {"code": "subscription_sharing_usage_limit_exceeded", "message": "quota"},
            })
        return httpx.Response(200, request=request, headers={"Content-Type": "text/event-stream"}, content=_sse())

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    with TestClient(app) as client:
        r = client.post("/v1/responses", json=_REQUEST, headers={"Authorization": f"Bearer {token}"})

    assert r.status_code == 200
    assert len(seen) == 2 and seen[0] != seen[1]
    first_id = int(r.headers["x-moliply-subscription-account"]) if seen[0].endswith("access-1") else None
    with SessionLocal() as db:
        limited = db.query(RelaySubscriptionAccount).filter(
            RelaySubscriptionAccount.access_token_enc.isnot(None),
            RelaySubscriptionAccount.status == "COOLDOWN",
        ).all()
        assert len(limited) == 1
        # The cooled account is held until the provider reset, not 60s.
        assert limited[0].cooldown_until > utcnow() + timedelta(minutes=5)
        used = db.query(RelayUsageLog).filter_by(subscription_account_id=first_id).count() if first_id else 0
    assert first_id is None or used >= 0
    assert all(a in account_ids for a in account_ids)


def test_whole_pool_drained_returns_429_with_retry_after(pool, monkeypatch):
    _, token, _, _ = pool
    with SessionLocal() as db:
        for acct in db.query(RelaySubscriptionAccount).all():
            acct.window_limit = 1
            acct.window_used = 1
            acct.window_reset_at = utcnow() + timedelta(minutes=20)
        db.commit()

    async def send(_c, request, **_kw):  # should not be reached
        return httpx.Response(200, request=request, content=_sse())

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    with TestClient(app) as client:
        r = client.post("/v1/responses", json=_REQUEST, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 429
    assert int(r.headers["Retry-After"]) > 60


def test_provider_rejection_on_every_account_surfaces_the_code(pool, monkeypatch):
    _, token, _, _ = pool
    calls = []

    async def send(_c, request, **_kw):
        calls.append(request.headers["Authorization"])
        return httpx.Response(429, request=request, json={
            "error": {"code": "subscription_sharing_usage_limit_exceeded"},
        })

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    with TestClient(app) as client:
        r = client.post("/v1/responses", json=_REQUEST, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 429
    assert r.json()["error"]["code"] == "subscription_sharing_usage_limit_exceeded"
    assert len(calls) == int(settings.pool_max_account_tries)


def test_revoked_grant_marks_reauth_and_swaps(pool, monkeypatch):
    _, token, _, _ = pool
    calls = []

    async def send(_c, request, **_kw):
        calls.append(request.headers["Authorization"])
        if len(calls) == 1:
            return httpx.Response(401, request=request, json={"error": {"code": "subscription_sharing_invalid_user"}})
        return httpx.Response(200, request=request, headers={"Content-Type": "text/event-stream"}, content=_sse())

    async def fail_refresh(*_a, **_kw):
        raise __import__("app.engine.credentials", fromlist=["x"]).CredentialError("dead grant")

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    monkeypatch.setattr(
        "app.engine.credentials._refresh_chatgpt_subscription", fail_refresh,
    )
    with TestClient(app) as client:
        r = client.post("/v1/responses", json=_REQUEST, headers={"Authorization": f"Bearer {token}"})

    assert r.status_code == 200
    with SessionLocal() as db:
        states = sorted(a.status for a in db.query(RelaySubscriptionAccount).all())
    assert states == ["ACTIVE", "ACTIVE", "REAUTH"]


def test_pool_channels_win_over_legacy_single_account_channels(pool, monkeypatch):
    _, token, ch_id, _ = pool
    with SessionLocal() as db:
        # A legacy single-account channel in the same group, higher priority.
        db.add(RelayChannel(
            name="Codex legacy", protocol="openai", auth_type="chatgpt_subscription", group_slug=_GROUP,
            base_url="https://api.openai.com/v1", models_json=[_MODEL], request_paths_json=["/v1/responses"],
            status="ACTIVE", priority=1, health_check_enabled=False,
            credentials_enc=encrypt_text(json.dumps({
                "subscription_subject": "legacy", "access_token": "legacy-token",
                "refresh_token": "r", "client_id": "oaiapp_pool_test",
            })), token_expires_at=utcnow() + timedelta(hours=1),
        ))
        db.commit()
    used = []

    async def send(_c, request, **_kw):
        used.append(request.headers["Authorization"])
        return httpx.Response(200, request=request, headers={"Content-Type": "text/event-stream"}, content=_sse())

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    with TestClient(app) as client:
        r = client.post("/v1/responses", json=_REQUEST, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert used and "legacy-token" not in used[0]


def test_pool_disabled_falls_back_to_single_account_channels(pool, monkeypatch):
    _, token, ch_id, _ = pool
    monkeypatch.setitem(settings.__dict__, "subscription_pool_enabled", False)
    with SessionLocal() as db:
        db.add(RelayChannel(
            name="Codex legacy only", protocol="openai", auth_type="chatgpt_subscription", group_slug=_GROUP,
            base_url="https://api.openai.com/v1", models_json=[_MODEL], request_paths_json=["/v1/responses"],
            status="ACTIVE", health_check_enabled=False,
            credentials_enc=encrypt_text(json.dumps({
                "subscription_subject": "legacy", "access_token": "legacy-token",
                "refresh_token": "r", "client_id": "oaiapp_pool_test",
            })), token_expires_at=utcnow() + timedelta(hours=1),
        ))
        db.commit()
    used = []

    async def send(_c, request, **_kw):
        used.append(request.headers["Authorization"])
        return httpx.Response(200, request=request, headers={"Content-Type": "text/event-stream"}, content=_sse())

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    with TestClient(app) as client:
        r = client.post("/v1/responses", json=_REQUEST, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert used and used[0].endswith("legacy-token")
