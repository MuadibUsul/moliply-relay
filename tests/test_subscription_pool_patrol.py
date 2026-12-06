"""Pool patrol + warming: window roll, cooldown recovery, idle egress reclaim."""

from __future__ import annotations

import asyncio
from datetime import timedelta

import httpx
import pytest

from app.config import settings
from app.crypto import encrypt_text
from app.database import SessionLocal, init_db
from app.engine import patrol
from app.engine import subscription_pool as sp
from app.models import RelayChannel, RelayGroup, RelayPoolProxy, RelaySubscriptionAccount, utcnow

_GROUP = "sub-pool-patrol"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for key, value in {
        "subscription_pool_enabled": True,
        "warm_enabled": True,
        "warm_concurrency": 2,
        "patrol_enabled": True,
        "patrol_concurrency": 2,
        "chatgpt_subscription_client_id": "oaiapp_patrol",
        "chatgpt_subscription_group_slug": _GROUP,
        "proxy_pool_egress_verify_url": "",
    }.items():
        monkeypatch.setitem(settings.__dict__, key, value)
    init_db()
    with SessionLocal() as db:
        db.query(RelaySubscriptionAccount).delete()
        db.query(RelayPoolProxy).delete()
        db.query(RelayChannel).filter_by(group_slug=_GROUP).delete()
        db.query(RelayGroup).filter_by(slug=_GROUP).delete()
        db.add(RelayGroup(slug=_GROUP, name=_GROUP))
        db.commit()
    yield
    with SessionLocal() as db:
        db.query(RelaySubscriptionAccount).delete()
        db.query(RelayPoolProxy).delete()
        db.query(RelayChannel).filter_by(group_slug=_GROUP).delete()
        db.query(RelayGroup).filter_by(slug=_GROUP).delete()
        db.commit()


def _channel(db) -> RelayChannel:
    ch = RelayChannel(
        name="patrol pool", protocol="openai", auth_type=sp.SUBSCRIPTION_POOL_AUTH,
        group_slug=_GROUP, base_url="https://api.openai.com/v1", status="ACTIVE",
    )
    db.add(ch)
    db.commit()
    return ch


def _account(db, ch, **kw) -> RelaySubscriptionAccount:
    acct = RelaySubscriptionAccount(
        provider="openai", channel_id=ch.id, subject=kw.pop("subject", "s"),
        access_token_enc=encrypt_text("tok"), refresh_token_enc=encrypt_text("ref"),
        token_expires_at=utcnow() + timedelta(hours=1), **kw,
    )
    db.add(acct)
    db.commit()
    return acct


@pytest.mark.parametrize("warm_enabled", [False, True])
def test_patrol_rolls_windows_and_reports_low_watermark(monkeypatch, warm_enabled):
    monkeypatch.setitem(settings.__dict__, "warm_enabled", warm_enabled)
    with SessionLocal() as db:
        ch = _channel(db)
        # One account whose window already elapsed, one drained until later.
        _account(db, ch, subject="elapsed", window_limit=1, window_used=1,
                 window_reset_at=utcnow() - timedelta(minutes=1), last_warm_at=utcnow() - timedelta(days=2))
        _account(db, ch, subject="drained", window_limit=1, window_used=1,
                 window_reset_at=utcnow() + timedelta(hours=1), last_warm_at=utcnow() - timedelta(days=2))

    calls: list[str] = []

    async def post(_c, url, **kw):
        calls.append(url)
        return httpx.Response(200, json={}, request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    result = asyncio.run(patrol.run_patrol_cycle_once(SessionLocal, probe_channels=True))

    pool_patrol = result["subscription_pool_patrol"]
    assert pool_patrol["rolled_windows"] >= 1
    with SessionLocal() as db:
        elapsed = db.query(RelaySubscriptionAccount).filter_by(subject="elapsed").one()
        assert elapsed.window_used == 0
    if warm_enabled:
        assert result["warming"]["attempted"] >= 1


def test_reverted_account_returns_to_active_after_cooldown(monkeypatch):
    with SessionLocal() as db:
        ch = _channel(db)
        ident = _account(
            db, ch, subject="cooled", status="COOLDOWN",
            cooldown_until=utcnow() - timedelta(minutes=1),
        )

    async def post(_c, url, **kw):
        return httpx.Response(200, json={}, request=httpx.Request("POST", url))

    async def refresh(*_a, **_kw):
        return {"access_token": "tok2", "refresh_token": "ref2", "expires_in": 3600}

    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    monkeypatch.setattr("app.engine.credentials._refresh_chatgpt_subscription", refresh)
    asyncio.run(patrol.run_patrol_cycle_once(SessionLocal, probe_channels=True))
    with SessionLocal() as db:
        assert db.get(RelaySubscriptionAccount, ident.id).status == "ACTIVE"


def test_patrol_skips_the_channel_level_probe_for_pool_channels(monkeypatch):
    with SessionLocal() as db:
        _channel(db)

    called: list[int] = []

    async def fake_probe(_sf, cid, **_kw):
        called.append(cid)
        return {"channel_id": cid, "ok": True}

    monkeypatch.setattr(patrol, "probe_single_channel", fake_probe)
    asyncio.run(patrol.run_patrol_cycle_once(SessionLocal, probe_channels=True))
    with SessionLocal() as db:
        pool_id = db.query(RelayChannel).filter_by(group_slug=_GROUP).one().id
    assert pool_id not in called


def test_warming_is_skipped_when_disabled(monkeypatch):
    monkeypatch.setitem(settings.__dict__, "warm_enabled", False)
    with SessionLocal() as db:
        ch = _channel(db)
        _account(db, ch, last_warm_at=utcnow() - timedelta(days=3))

    async def post(_c, url, **kw):
        raise AssertionError("should not warm")

    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    result = asyncio.run(patrol.run_patrol_cycle_once(SessionLocal, probe_channels=True))
    assert result["warming"] == {}


def test_warming_sends_one_minimal_turn_with_the_account_identity(monkeypatch):
    with SessionLocal() as db:
        ch = _channel(db)
        acct = _account(db, ch, last_warm_at=utcnow() - timedelta(days=3))
        acct_id = acct.id

    seen = {}

    async def post(_c, url, headers=None, json=None, **_kw):
        seen["url"] = url
        seen["headers"] = headers or {}
        seen["body"] = json or {}
        return httpx.Response(200, json={}, request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    assert asyncio.run(sp.warm_account(SessionLocal, acct_id)) is True
    assert seen["url"].endswith("/v1/responses")
    assert seen["headers"]["chatgpt-account-id"] == "s"
    assert seen["body"]["stream"] is True
